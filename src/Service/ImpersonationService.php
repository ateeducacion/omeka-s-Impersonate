<?php

declare(strict_types=1);

namespace Impersonate\Service;

use DateTimeImmutable;
use Doctrine\ORM\EntityManagerInterface;
use Impersonate\Log\ImpersonationAuditLogger;
use Impersonate\Permissions\RoleHierarchy;
use Laminas\Authentication\AuthenticationService;
use Laminas\Session\Container;
use Laminas\Session\SessionManager;
use Laminas\Validator\Csrf;
use Omeka\Entity\User;
use Omeka\Mvc\Exception\PermissionDeniedException;
use Omeka\Permissions\Acl;
use Omeka\Settings\Settings;

class ImpersonationService
{
    public const SESSION_NAMESPACE = 'impersonate';
    public const SESSION_ORIGINAL = 'original';
    public const SESSION_IMPERSONATED = 'impersonated';
    /**
     * Key, inside the impersonated state, of the fingerprint of the session ID
     * the impersonation was started in. A session ID rotated by anything else
     * (a login, another authentication module) breaks the binding.
     */
    public const SESSION_BINDING = 'session';
    /**
     * User setting of the original administrator that records the binding of
     * their one active impersonation, outside the session. Omeka's database
     * session handler has no locking: a request still running on a rotated or
     * invalidated session writes its stale copy back and recreates it. The
     * record is a single-use grant, consumed on return and revoked on
     * termination, login and logout, which makes such a copy worthless.
     */
    public const ACTIVE_SESSION_SETTING = ActiveImpersonationGrants::SETTING_ID;

    public const CSRF_START = 'impersonate_start';
    public const CSRF_END = 'impersonate_end';

    private const CSRF_TIMEOUT = 900;

    private AuthenticationService $authenticationService;
    private EntityManagerInterface $entityManager;
    private SessionManager $sessionManager;
    private ?Settings $settings = null;
    private ?Container $sessionContainer = null;
    private array $csrfTokens = [];
    /** @var array<string, Container> */
    private array $csrfContainers = [];
    private ImpersonationAuditLogger $auditLogger;
    private ?ActiveImpersonationGrants $grants = null;
    private ?Acl $acl;

    public function __construct(
        AuthenticationService $authenticationService,
        EntityManagerInterface $entityManager,
        SessionManager $sessionManager,
        $settings = null,
        ?ImpersonationAuditLogger $auditLogger = null,
        ?ActiveImpersonationGrants $grants = null,
        ?Acl $acl = null
    ) {
        $this->authenticationService = $authenticationService;
        $this->entityManager = $entityManager;
        $this->sessionManager = $sessionManager;
        if ($settings instanceof Settings) {
            $this->settings = $settings;
        }
        $this->auditLogger = $auditLogger ?? new ImpersonationAuditLogger();
        $this->grants = $grants;
        $this->acl = $acl;
    }

    /**
     * A role RoleHierarchy ranks, or one another module registers in the ACL
     * (IsolatedSites' site_editor, for example). A removed, retired or
     * misspelled role is neither, and fails closed; so does every custom role
     * when no ACL is given.
     */
    private function isRecognizedTargetRole(string $role): bool
    {
        return RoleHierarchy::isKnown($role)
            || ($role !== '' && $this->acl !== null && $this->acl->hasRole($role));
    }

    public function currentUser(): ?User
    {
        $identity = $this->authenticationService->getIdentity();
        return $identity instanceof User ? $identity : null;
    }

    public function currentUserCanManage(): bool
    {
        $user = $this->currentUser();
        if (!$user) {
            return false;
        }

        // Rank only: Omeka's ACL grants site_admin a blanket allow on every
        // resource, so an ACL query cannot express the configured minimum role.
        $roleRank = RoleHierarchy::rank($user->getRole());
        $minimumRank = RoleHierarchy::rank($this->minimumRole());
        return $roleRank !== null && $minimumRank !== null && $roleRank >= $minimumRank;
    }

    public function canImpersonate(User $target): bool
    {
        // No start controls or nested starts while any impersonation state exists.
        if ($this->hasImpersonationState() || !$this->currentUserCanManage()) {
            return false;
        }

        $current = $this->currentUser();
        if (!$current) {
            return false;
        }

        $currentRole = $current->getRole();
        $targetRole = $target->getRole();
        if (!RoleHierarchy::isKnown($currentRole) || !$this->isRecognizedTargetRole($targetRole)) {
            return false;
        }

        $targetId = $target->getId();
        if ($targetId === null || (int) $targetId < 1) {
            return false;
        }
        if ($target === $current || $targetId === $current->getId()) {
            return false;
        }
        // Omeka's auth storage resolves only active users: writing an inactive
        // target would log the administrator out and orphan the session state.
        if (!$target->isActive()) {
            return false;
        }

        // Only allow impersonating strictly lower roles
        return RoleHierarchy::outranks($currentRole, $targetRole);
    }

    /**
     * True only while the session holds impersonation state that still meets
     * every security invariant (see stateViolation()).
     */
    public function isImpersonating(): bool
    {
        return $this->hasImpersonationState() && $this->checkState() === null;
    }

    public function getOriginalAdmin(): ?User
    {
        if (!$this->isImpersonating()) {
            return null;
        }

        $user = $this->entityManager->find(User::class, $this->originalUserId());
        return $user instanceof User ? $user : null;
    }

    public function getImpersonatedUser(): ?User
    {
        return $this->isImpersonating() ? $this->currentUser() : null;
    }

    /**
     * Re-checks an active impersonation on every request. When any invariant no
     * longer holds, the impersonation is terminated: its state is cleared, the
     * user is signed out and the session ID is rotated. The original
     * administrator is never restored on this path.
     *
     * @return bool True when an authenticated user was signed out.
     */
    public function enforceSessionInvariants(string $ipAddress): bool
    {
        if (!$this->hasImpersonationState()) {
            return false;
        }
        $violation = $this->checkState();
        if ($violation === null) {
            return false;
        }

        try {
            $hadIdentity = $this->currentUser() !== null;
        } catch (\Throwable $exception) {
            $hadIdentity = true;
        }
        $this->terminate('revalidate', $violation, $ipAddress);
        return $hadIdentity;
    }

    /**
     * Drops the impersonation state without touching the authenticated identity.
     * Called on login so state from a previous identity never carries over.
     */
    public function discardImpersonationState(): void
    {
        // Omeka has already rotated the session ID when user.login fires.
        $this->revokeActiveSession(false);
        $this->clearImpersonationState();
        $this->resetCsrfTokens();
    }

    /**
     * Omeka's logout, before it destroys the session: revokes this session's
     * grant, so a copy written back by a concurrent request cannot return to
     * the administrator. The administrator is never restored here. If the
     * revocation fails, the session is destroyed and the exception propagates:
     * the logout must not be reported as successful.
     */
    public function revokeOnLogout(string $ipAddress): void
    {
        if (!$this->hasImpersonationState()) {
            return;
        }
        $context = [
            'operation' => 'logout',
            'outcome' => 'terminated',
            'reason' => 'logout',
            'original_admin_id' => $this->originalUserId(),
            'target_user_id' => $this->impersonatedUserId(),
            'ip' => $ipAddress,
        ];
        try {
            $this->invalidateImpersonationSession();
        } catch (\Throwable $exception) {
            $context['outcome'] = 'failed';
            $this->auditLogger->error('impersonation.terminated', $context);
            throw $exception;
        }
        $this->auditLogger->notice('impersonation.terminated', $context);
    }

    public function startImpersonation(User $target, string $ipAddress): void
    {
        if ($this->hasImpersonationState()) {
            $this->auditStartFailure('impersonation.nested_attempt', 'nested_session', $target, $ipAddress);
            throw new \RuntimeException(
                'An impersonation session is already active. End it before starting a new one.' // @translate
            );
        }

        $currentUser = $this->currentUser();
        if ($currentUser === null) {
            $this->auditStartFailure('impersonation.start_denied', 'unauthenticated', $target, $ipAddress);
            throw new PermissionDeniedException('You must be authenticated to impersonate another user.'); // @translate
        }

        $currentId = $currentUser->getId();
        if ($currentId === null || (int) $currentId < 1) {
            $this->auditStartFailure('impersonation.start_denied', 'invalid_current_user', $target, $ipAddress);
            throw new PermissionDeniedException('The authenticated user could not be identified.'); // @translate
        }

        if (!RoleHierarchy::isKnown($currentUser->getRole())) {
            $this->auditStartFailure('impersonation.start_denied', 'unknown_current_role', $target, $ipAddress);
            throw new PermissionDeniedException(
                'Your account role is not recognized, so impersonation is disabled.' // @translate
            );
        }

        if (!$this->canImpersonate($target)) {
            $this->auditStartFailure(
                'impersonation.start_denied',
                $this->startDenialReason($target, $currentUser),
                $target,
                $ipAddress
            );
            throw new PermissionDeniedException('You do not have permission to impersonate this user.'); // @translate
        }

        // Rotate first: if it fails nothing has changed and the administrator
        // simply stays signed in as themselves.
        try {
            $this->rotateSessionId();
        } catch (\RuntimeException $exception) {
            $this->auditLogger->warning(
                'impersonation.start_failed',
                $this->startContext('session_rotation_failed', $currentUser, $target, $ipAddress)
            );
            throw new \RuntimeException(
                'The session could not be secured, so impersonation was not started.' // @translate
            );
        }

        try {
            $binding = $this->sessionFingerprint();
            $this->requireGrants()->grant((int) $currentId, (string) $binding);
            $session = $this->getSessionContainer();
            $session->offsetSet(self::SESSION_ORIGINAL, [
                'user_id' => (int) $currentId,
                'started_at' => (new DateTimeImmutable())->format(DATE_ATOM),
            ]);
            $session->offsetSet(self::SESSION_IMPERSONATED, [
                'user_id' => (int) $target->getId(),
                'started_at' => (new DateTimeImmutable())->format(DATE_ATOM),
                self::SESSION_BINDING => $binding,
            ]);
            $this->authenticationService->getStorage()->write($target);
            $this->resetCsrfTokens();
        } catch (\Throwable $exception) {
            // Never leave a half-applied transition behind: sign out entirely.
            // The context is built from objects already in memory, and the
            // audit is written only after the cleanup has run.
            $context = $this->startContext('transition_failed', $currentUser, $target, $ipAddress);
            $context['outcome'] = 'failed';
            $this->invalidateThenAudit('warning', 'impersonation.start_failed', $context);
            throw new \RuntimeException(
                'Impersonation could not be started. Please sign in again.' // @translate
            );
        }

        $this->auditLogger->notice('impersonation.start', [
            'operation' => 'start',
            'outcome' => 'success',
            'original_admin_id' => (int) $currentId,
            'target_user_id' => $target->getId(),
            'original_role' => $currentUser->getRole(),
            'current_role' => $currentUser->getRole(),
            'target_role' => $target->getRole(),
            'ip' => $ipAddress,
        ]);
    }

    public function endImpersonation(string $ipAddress): void
    {
        $currentUser = $this->currentUser();

        if (!$this->hasImpersonationState()) {
            $this->auditLogger->warning('impersonation.end_denied', [
                'operation' => 'end',
                'outcome' => 'rejected',
                'reason' => 'no_active_session',
                'current_user_id' => $currentUser ? $currentUser->getId() : null,
                'current_role' => $currentUser ? $currentUser->getRole() : null,
                'ip' => $ipAddress,
            ]);
            throw new PermissionDeniedException('Impersonation session not found.'); // @translate
        }

        $violation = $this->checkState();
        if ($violation !== null) {
            $this->terminate('end', $violation, $ipAddress);
            throw new PermissionDeniedException(
                'The impersonation session is no longer valid. Please sign in again.' // @translate
            );
        }

        $originalUserId = $this->originalUserId();
        $impersonatedUserId = $this->impersonatedUserId();

        try {
            $originalUser = $this->entityManager->find(User::class, $originalUserId);
            if (!$originalUser instanceof User) {
                throw new \RuntimeException('The original account disappeared during the transition.');
            }
            // The grant is single-use: of concurrent returns, and of a return
            // racing a revocation, only the request that deletes it goes on.
            $consumed = $this->requireGrants()->consume((int) $originalUserId, (string) $this->binding());
        } catch (\Throwable $exception) {
            $consumed = null;
        }
        if ($consumed === false) {
            $this->terminate('end', 'session_revoked', $ipAddress);
            throw new PermissionDeniedException(
                'The impersonation session is no longer valid. Please sign in again.' // @translate
            );
        }

        // The privileged identity is only written once the session ID has
        // demonstrably changed, so the pre-transition ID can never carry it.
        try {
            if ($consumed !== true) {
                throw new \RuntimeException('The impersonation grant could not be consumed.');
            }
            $this->rotateSessionId();
            $this->authenticationService->getStorage()->write($originalUser);
            $this->clearImpersonationState();
            $this->resetCsrfTokens();
        } catch (\Throwable $exception) {
            $this->invalidateThenAudit('error', 'impersonation.restore_failed', [
                'operation' => 'end',
                'outcome' => 'failed',
                'reason' => 'transition_failed',
                'original_admin_id' => $originalUserId,
                'target_user_id' => $impersonatedUserId,
                'current_role' => $currentUser ? $currentUser->getRole() : null,
                'ip' => $ipAddress,
            ]);
            throw new \RuntimeException(
                'The administrator session could not be restored. Please sign in again.' // @translate
            );
        }

        $this->auditLogger->notice('impersonation.end', [
            'operation' => 'end',
            'outcome' => 'success',
            'original_admin_id' => $originalUserId,
            'target_user_id' => $impersonatedUserId,
            'original_role' => $originalUser->getRole(),
            'current_role' => $currentUser ? $currentUser->getRole() : null,
            'target_role' => $currentUser ? $currentUser->getRole() : null,
            'ip' => $ipAddress,
        ]);
    }

    /**
     * Audits a request that Omeka's ACL rejected before the controller ran.
     */
    public function recordAccessDenied(string $operation, string $ipAddress): void
    {
        $currentUser = $this->currentUser();
        $this->auditLogger->warning('impersonation.' . $operation . '_denied', [
            'operation' => $operation,
            'outcome' => 'rejected',
            'reason' => 'acl_denied',
            'current_user_id' => $currentUser ? $currentUser->getId() : null,
            'current_role' => $currentUser ? $currentUser->getRole() : null,
            'ip' => $ipAddress,
        ]);
    }

    public function getCsrfToken(string $name): string
    {
        if (!isset($this->csrfTokens[$name])) {
            $validator = $this->buildCsrfValidator($name);
            $this->csrfTokens[$name] = $validator->getHash();
        }

        return $this->csrfTokens[$name];
    }

    public function isCsrfTokenValid(string $name, ?string $token): bool
    {
        if ($token === null || $token === '') {
            return false;
        }

        $validator = $this->buildCsrfValidator($name);
        return $validator->isValid($token);
    }

    public function recordCsrfFailure(string $operation, string $ipAddress): void
    {
        $currentUser = $this->currentUser();
        $this->auditLogger->warning('impersonation.csrf_rejected', [
            'operation' => $operation,
            'outcome' => 'rejected',
            'reason' => 'invalid_csrf_token',
            'current_user_id' => $currentUser ? $currentUser->getId() : null,
            'original_admin_id' => $this->originalUserId(),
            'target_user_id' => $this->impersonatedUserId(),
            'current_role' => $currentUser ? $currentUser->getRole() : null,
            'ip' => $ipAddress,
        ]);
    }

    private function minimumRole(): string
    {
        $configured = $this->settings ? $this->settings->get('impersonate_min_role') : null;
        return RoleHierarchy::normalizeMinimumRole($configured);
    }

    /**
     * stateViolation() that fails closed: if the check itself cannot run (a
     * database or storage error), the impersonation is treated as invalid.
     */
    private function checkState(): ?string
    {
        try {
            return $this->stateViolation();
        } catch (\Throwable $exception) {
            return 'revalidation_failed';
        }
    }

    /**
     * Returns null when the session holds a valid impersonation, otherwise the
     * audit reason why it is invalid.
     */
    private function stateViolation(): ?string
    {
        $originalId = $this->originalUserId();
        $impersonatedId = $this->impersonatedUserId();
        if ($originalId === null || $impersonatedId === null || $originalId === $impersonatedId) {
            return 'malformed_state';
        }

        // The state must belong to this very session: state started before the
        // binding existed, copied into another session, or kept across a
        // session ID rotated by something else is never trusted.
        $state = $this->getSessionContainer()->offsetGet(self::SESSION_IMPERSONATED);
        $binding = $state[self::SESSION_BINDING] ?? null;
        if (!is_string($binding) || preg_match('/^[0-9a-f]{64}\z/', $binding) !== 1) {
            return 'session_unbound';
        }
        $fingerprint = $this->sessionFingerprint();
        if ($fingerprint === null || !hash_equals($binding, $fingerprint)) {
            return 'session_mismatch';
        }

        // The signed-in identity must still be the one this session switched to.
        $current = $this->currentUser();
        if ($current === null || $current->getId() !== $impersonatedId) {
            return 'identity_mismatch';
        }
        if (!$current->isActive()) {
            return 'target_inactive';
        }

        $original = $this->entityManager->find(User::class, $originalId);
        if (!$original instanceof User) {
            return 'original_account_missing';
        }
        if (!$original->isActive()) {
            return 'original_account_inactive';
        }

        $originalRole = $original->getRole();
        $currentRole = $current->getRole();
        if (!RoleHierarchy::isKnown($originalRole) || !$this->isRecognizedTargetRole($currentRole)) {
            return 'unknown_role';
        }
        if (RoleHierarchy::rank($originalRole) < RoleHierarchy::rank($this->minimumRole())) {
            return 'original_below_minimum';
        }
        if (!RoleHierarchy::outranks($originalRole, $currentRole)) {
            return 'insufficient_privilege';
        }

        // The server-side record must still name this session: it is revoked
        // when the impersonation ends or is terminated, and replaced when the
        // administrator starts another one.
        if (!$this->requireGrants()->isCurrent($originalId, $binding)) {
            return 'session_revoked';
        }
        return null;
    }

    private function requireGrants(): ActiveImpersonationGrants
    {
        if (!$this->grants instanceof ActiveImpersonationGrants) {
            throw new \RuntimeException('The impersonation grants are not available.');
        }
        return $this->grants;
    }

    /** The session binding stored with the impersonation state, if any. */
    private function binding(): ?string
    {
        $state = $this->getSessionContainer()->offsetGet(self::SESSION_IMPERSONATED);
        $binding = is_array($state) ? ($state[self::SESSION_BINDING] ?? null) : null;
        return is_string($binding) ? $binding : null;
    }

    /**
     * Deletes the original administrator's active-session record if it still
     * belongs to this state: a newer impersonation's record is left alone.
     * Unless told otherwise, the state must also be in the session it was
     * started in, so terminating a copy never ends the genuine session.
     */
    private function revokeActiveSession(bool $requireOwnSession = true): void
    {
        $originalId = $this->originalUserId();
        $binding = $this->binding();
        if ($originalId === null || $binding === null || !$this->grants instanceof ActiveImpersonationGrants) {
            return;
        }
        if ($requireOwnSession && !hash_equals($binding, (string) $this->sessionFingerprint())) {
            return;
        }
        // Atomic and conditional: a newer impersonation's grant is never deleted.
        $this->grants->consume($originalId, $binding);
    }

    private function terminate(string $operation, string $reason, string $ipAddress): void
    {
        $context = [
            'operation' => $operation,
            'outcome' => 'terminated',
            'reason' => $reason,
            'ip' => $ipAddress,
        ];
        try {
            $currentUser = $this->currentUser();
            $context += [
                'original_admin_id' => $this->originalUserId(),
                'target_user_id' => $this->impersonatedUserId(),
                'current_user_id' => $currentUser ? $currentUser->getId() : null,
                'current_role' => $currentUser ? $currentUser->getRole() : null,
            ];
        } catch (\Throwable $exception) {
            // Best effort: the audit context must never prevent the cleanup.
        }
        $this->invalidateThenAudit('warning', 'impersonation.terminated', $context);
    }

    /**
     * Runs the security cleanup first and audits afterwards, whatever happens:
     * a failing audit cannot stop the cleanup, and a failing cleanup is still
     * audited before its exception propagates.
     */
    private function invalidateThenAudit(string $level, string $event, array $context): void
    {
        try {
            $this->invalidateImpersonationSession();
        } finally {
            $this->auditLogger->$level($event, $context);
        }
    }

    /**
     * Audit context of a start attempt from the objects already in memory:
     * no database lookup, so it cannot fail during error recovery.
     */
    private function startContext(string $reason, User $currentUser, User $target, string $ipAddress): array
    {
        return [
            'operation' => 'start',
            'outcome' => 'rejected',
            'reason' => $reason,
            'original_admin_id' => $currentUser->getId(),
            'target_user_id' => $target->getId(),
            'original_role' => $currentUser->getRole(),
            'current_role' => $currentUser->getRole(),
            'target_role' => $target->getRole(),
            'ip' => $ipAddress,
        ];
    }

    private function startDenialReason(User $target, User $current): string
    {
        if (!$this->isRecognizedTargetRole($target->getRole())) {
            return 'unknown_target_role';
        }
        if ($target === $current || $target->getId() === $current->getId()) {
            return 'self_impersonation';
        }
        if (!$target->isActive()) {
            return 'target_inactive';
        }
        $currentRank = RoleHierarchy::rank($current->getRole());
        $targetRank = RoleHierarchy::rank($target->getRole());
        if ($currentRank !== null && $targetRank !== null && $targetRank >= $currentRank) {
            return 'insufficient_privilege';
        }
        return 'authorization_failed';
    }

    private function auditStartFailure(
        string $event,
        string $reason,
        User $target,
        string $ipAddress
    ): void {
        $context = [
            'operation' => 'start',
            'outcome' => 'rejected',
            'reason' => $reason,
            'target_user_id' => $target->getId(),
            'target_role' => $target->getRole(),
            'ip' => $ipAddress,
        ];
        try {
            $currentUser = $this->currentUser();
            $originalUserId = $this->originalUserId();
            $originalRole = null;
            if ($originalUserId !== null) {
                // Nested attempt: the original administrator differs from the
                // signed-in user, so it is looked up for the record.
                $originalAdmin = $this->entityManager->find(User::class, $originalUserId);
                $originalRole = $originalAdmin instanceof User ? $originalAdmin->getRole() : null;
            } elseif ($currentUser) {
                $originalUserId = $currentUser->getId();
                $originalRole = $currentUser->getRole();
            }
            $context += [
                'original_admin_id' => $originalUserId,
                'original_role' => $originalRole,
                'current_role' => $currentUser ? $currentUser->getRole() : null,
            ];
        } catch (\Throwable $exception) {
            // Best effort: an incomplete record is better than a failed request.
        }
        $this->auditLogger->warning($event, $context);
    }

    private function getSessionContainer(): Container
    {
        if (!$this->sessionContainer instanceof Container) {
            $this->sessionContainer = new Container(self::SESSION_NAMESPACE, $this->sessionManager);
        }

        return $this->sessionContainer;
    }

    private function originalUserId(): ?int
    {
        return $this->sessionUserId(self::SESSION_ORIGINAL);
    }

    private function impersonatedUserId(): ?int
    {
        return $this->sessionUserId(self::SESSION_IMPERSONATED);
    }

    private function sessionUserId(string $key): ?int
    {
        $state = $this->getSessionContainer()->offsetGet($key);
        if (!is_array($state) || !array_key_exists('user_id', $state)) {
            return null;
        }

        // The module only ever stores native integers: anything else (numeric
        // strings, floats, booleans, arrays, objects) is malformed.
        $userId = $state['user_id'];
        return is_int($userId) && $userId > 0 ? $userId : null;
    }

    /**
     * One-way fingerprint of the current session ID. It is stored only inside
     * the session itself and never logged.
     */
    private function sessionFingerprint(): ?string
    {
        $id = (string) $this->sessionManager->getId();
        return $id === '' ? null : hash('sha256', $id);
    }

    private function clearImpersonationState(): void
    {
        $session = $this->getSessionContainer();
        $session->offsetUnset(self::SESSION_ORIGINAL);
        $session->offsetUnset(self::SESSION_IMPERSONATED);
    }

    private function hasImpersonationState(): bool
    {
        $session = $this->getSessionContainer();
        return $session->offsetExists(self::SESSION_ORIGINAL)
            || $session->offsetExists(self::SESSION_IMPERSONATED);
    }

    /**
     * Signs the user out and discards impersonation state. If any step fails
     * the whole session is destroyed, so no identity can survive.
     */
    private function invalidateImpersonationSession(): void
    {
        try {
            $this->authenticationService->getStorage()->clear();
            $this->revokeActiveSession();
            $this->clearImpersonationState();
            $this->resetCsrfTokens();
            $this->rotateSessionId();
        } catch (\Throwable $exception) {
            $this->sessionManager->destroy(['send_expire_cookie' => true, 'clear_storage' => true]);
            throw new \RuntimeException(
                'The session could not be invalidated and was destroyed.', // @translate
                0,
                $exception
            );
        }
    }

    /**
     * Laminas' regenerateId() neither reports session_regenerate_id() failures
     * nor does anything without an active session, so success is verified by
     * comparing the identifiers.
     */
    private function rotateSessionId(): void
    {
        $previous = (string) $this->sessionManager->getId();
        $this->sessionManager->regenerateId(true);
        $current = (string) $this->sessionManager->getId();
        if ($current === '' || $current === $previous) {
            throw new \RuntimeException('The session identifier could not be rotated.');
        }
    }

    private function resetCsrfTokens(): void
    {
        $this->csrfTokens = [];
        foreach ([self::CSRF_START, self::CSRF_END] as $name) {
            $validator = new Csrf(['name' => $name]);
            $container = new Container($validator->getSessionName(), $this->sessionManager);
            unset($container['tokenList'], $container['hash']);
        }
        $this->csrfContainers = [];
    }

    private function buildCsrfValidator(string $name): Csrf
    {
        $validator = new Csrf([
            'name' => $name,
            'timeout' => self::CSRF_TIMEOUT,
        ]);
        // Ensure the validator uses our SessionManager-backed container, stable per session name
        $sessionName = $validator->getSessionName();
        if (!isset($this->csrfContainers[$sessionName])) {
            $this->csrfContainers[$sessionName] = new Container($sessionName, $this->sessionManager);
        }
        $validator->setSession($this->csrfContainers[$sessionName]);
        return $validator;
    }
}
