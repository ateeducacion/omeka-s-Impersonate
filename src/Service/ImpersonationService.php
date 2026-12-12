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
use Omeka\Settings\Settings;

class ImpersonationService
{
    public const SESSION_NAMESPACE = 'impersonate';
    public const SESSION_ORIGINAL = 'original';
    public const SESSION_IMPERSONATED = 'impersonated';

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

    public function __construct(
        AuthenticationService $authenticationService,
        EntityManagerInterface $entityManager,
        SessionManager $sessionManager,
        $settings = null,
        ?ImpersonationAuditLogger $auditLogger = null
    ) {
        $this->authenticationService = $authenticationService;
        $this->entityManager = $entityManager;
        $this->sessionManager = $sessionManager;
        if ($settings instanceof Settings) {
            $this->settings = $settings;
        }
        $this->auditLogger = $auditLogger ?? new ImpersonationAuditLogger();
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
        if (!$this->currentUserCanManage()) {
            return false;
        }

        $current = $this->currentUser();
        if (!$current) {
            return false;
        }

        $currentRole = $current->getRole();
        $targetRole = $target->getRole();
        if (!RoleHierarchy::isKnown($currentRole) || !RoleHierarchy::isKnown($targetRole)) {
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
     * True only while the authenticated user is the impersonated user recorded
     * in the session. Leftover state that belongs to another identity (for
     * example after the impersonated account was deactivated and someone else
     * logged in) never counts as an active impersonation.
     */
    public function isImpersonating(): bool
    {
        $impersonatedUserId = $this->impersonatedUserId();
        $current = $this->currentUser();
        return $this->originalUserId() !== null
            && $impersonatedUserId !== null
            && $current !== null
            && $current->getId() === $impersonatedUserId;
    }

    /**
     * Drops the impersonation state without touching the authenticated identity.
     * Called on login so state from a previous identity never carries over.
     */
    public function discardImpersonationState(): void
    {
        $this->clearImpersonationState();
        $this->resetCsrfTokens();
    }

    public function getOriginalAdmin(): ?User
    {
        $userId = $this->originalUserId();
        if ($userId === null) {
            return null;
        }

        $user = $this->entityManager->find(User::class, $userId);
        return $user instanceof User ? $user : null;
    }

    public function getImpersonatedUser(): ?User
    {
        return $this->isImpersonating() ? $this->currentUser() : null;
    }

    public function startImpersonation(User $target, string $ipAddress): void
    {
        if ($this->hasImpersonationState()) {
            $this->auditStartFailure('impersonation.nested_attempt', 'nested_session', $target, $ipAddress);
            throw new \RuntimeException(
                'An impersonation session is already active. '
                . 'End it before starting a new one.'
            );
        }

        $currentUser = $this->currentUser();
        if ($currentUser === null) {
            $this->auditStartFailure('impersonation.start_denied', 'unauthenticated', $target, $ipAddress);
            throw new PermissionDeniedException('You must be authenticated to impersonate another user.');
        }

        $currentId = $currentUser->getId();
        if ($currentId === null || (int) $currentId < 1) {
            $this->auditStartFailure('impersonation.start_denied', 'invalid_current_user', $target, $ipAddress);
            throw new PermissionDeniedException('The authenticated user could not be identified.');
        }

        if (!RoleHierarchy::isKnown($currentUser->getRole())) {
            $this->auditStartFailure('impersonation.start_denied', 'unknown_current_role', $target, $ipAddress);
            throw new PermissionDeniedException(
                'Your account role is not recognized, so impersonation is disabled.'
            );
        }

        if (!$this->canImpersonate($target)) {
            $this->auditStartFailure(
                'impersonation.start_denied',
                $this->startDenialReason($target, $currentUser),
                $target,
                $ipAddress
            );
            throw new PermissionDeniedException('You do not have permission to impersonate this user.');
        }

        $session = $this->getSessionContainer();
        $session->offsetSet(self::SESSION_ORIGINAL, [
            'user_id' => (int) $currentId,
            'started_at' => (new DateTimeImmutable())->format(DATE_ATOM),
        ]);
        $session->offsetSet(self::SESSION_IMPERSONATED, [
            'user_id' => $target->getId(),
            'started_at' => (new DateTimeImmutable())->format(DATE_ATOM),
        ]);

        $this->sessionManager->regenerateId(true);
        $this->authenticationService->getStorage()->write($target);
        $this->resetCsrfTokens();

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
        $originalUserId = $this->originalUserId();
        $impersonatedUserId = $this->impersonatedUserId();
        $currentUser = $this->currentUser();

        if ($originalUserId === null) {
            $this->auditLogger->warning('impersonation.end_denied', [
                'operation' => 'end',
                'outcome' => 'rejected',
                'reason' => 'no_active_session',
                'target_user_id' => $impersonatedUserId,
                'current_role' => $currentUser ? $currentUser->getRole() : null,
                'ip' => $ipAddress,
            ]);
            throw new PermissionDeniedException('Impersonation session not found.');
        }

        if ($currentUser === null || $currentUser->getId() !== $impersonatedUserId) {
            // The state belongs to another identity: never restore the original
            // administrator for whoever happens to hold this session now.
            $this->clearImpersonationState();
            $this->resetCsrfTokens();
            $this->auditLogger->warning('impersonation.end_denied', [
                'operation' => 'end',
                'outcome' => 'rejected',
                'reason' => 'identity_mismatch',
                'original_admin_id' => $originalUserId,
                'target_user_id' => $impersonatedUserId,
                'current_role' => $currentUser ? $currentUser->getRole() : null,
                'ip' => $ipAddress,
            ]);
            throw new PermissionDeniedException('Impersonation session not found.');
        }

        $originalUser = $this->entityManager->find(User::class, $originalUserId);
        if (!$originalUser instanceof User) {
            $this->invalidateImpersonationSession();
            $this->auditLogger->error('impersonation.restore_failed', [
                'operation' => 'end',
                'outcome' => 'failed',
                'reason' => 'original_account_missing',
                'original_admin_id' => $originalUserId,
                'target_user_id' => $impersonatedUserId,
                'current_role' => $currentUser ? $currentUser->getRole() : null,
                'ip' => $ipAddress,
            ]);
            throw new \RuntimeException('The original administrator account no longer exists.');
        }

        if (method_exists($originalUser, 'isActive') && !$originalUser->isActive()) {
            $this->invalidateImpersonationSession();
            $this->auditLogger->error('impersonation.restore_failed', [
                'operation' => 'end',
                'outcome' => 'failed',
                'reason' => 'original_account_inactive',
                'original_admin_id' => $originalUserId,
                'target_user_id' => $impersonatedUserId,
                'original_role' => $originalUser->getRole(),
                'current_role' => $currentUser ? $currentUser->getRole() : null,
                'ip' => $ipAddress,
            ]);
            throw new \RuntimeException('The original administrator account is not active.');
        }

        $this->authenticationService->getStorage()->write($originalUser);
        $this->sessionManager->regenerateId(true);
        $this->clearImpersonationState();
        $this->resetCsrfTokens();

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

    private function startDenialReason(User $target, User $current): string
    {
        if (!RoleHierarchy::isKnown($target->getRole())) {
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
        $currentUser = $this->currentUser();
        $originalUserId = $this->originalUserId();
        if ($originalUserId === null && $currentUser) {
            $originalUserId = $currentUser->getId();
        }
        $originalAdmin = $originalUserId !== null
            ? $this->entityManager->find(User::class, $originalUserId)
            : null;

        $this->auditLogger->warning($event, [
            'operation' => 'start',
            'outcome' => 'rejected',
            'reason' => $reason,
            'original_admin_id' => $originalUserId,
            'target_user_id' => $target->getId(),
            'original_role' => $originalAdmin instanceof User ? $originalAdmin->getRole() : null,
            'current_role' => $currentUser ? $currentUser->getRole() : null,
            'target_role' => $target->getRole(),
            'ip' => $ipAddress,
        ]);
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

        $userId = filter_var($state['user_id'], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        return $userId === false ? null : (int) $userId;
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

    private function invalidateImpersonationSession(): void
    {
        $this->authenticationService->getStorage()->clear();
        $this->sessionManager->regenerateId(true);
        $this->clearImpersonationState();
        $this->resetCsrfTokens();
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
