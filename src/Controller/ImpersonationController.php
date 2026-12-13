<?php

declare(strict_types=1);

namespace Impersonate\Controller;

use Doctrine\ORM\EntityManagerInterface;
use Impersonate\Http\ClientIpAddress;
use Impersonate\Service\ImpersonationService;
use Laminas\Http\Response;
use Laminas\Mvc\Controller\AbstractActionController;
use Omeka\Entity\User;
use Omeka\Mvc\Exception\PermissionDeniedException;

class ImpersonationController extends AbstractActionController
{
    private EntityManagerInterface $entityManager;
    private ImpersonationService $impersonationService;
    private ClientIpAddress $clientIpAddress;

    public function __construct(
        EntityManagerInterface $entityManager,
        ImpersonationService $impersonationService,
        ?ClientIpAddress $clientIpAddress = null
    ) {
        $this->entityManager = $entityManager;
        $this->impersonationService = $impersonationService;
        $this->clientIpAddress = $clientIpAddress ?? new ClientIpAddress();
    }

    public function startAction()
    {
        $request = $this->getRequest();
        if (!$request->isPost()) {
            return $this->methodNotAllowed();
        }

        $params = $this->params()->fromPost();
        $params = is_array($params) ? $params : [];
        $csrfToken = $params['csrf'] ?? null;
        if (!is_string($csrfToken)
            || !$this->impersonationService->isCsrfTokenValid(ImpersonationService::CSRF_START, $csrfToken)
        ) {
            $this->impersonationService->recordCsrfFailure('start', $this->getIpAddress());
            return $this->errorResponse(Response::STATUS_CODE_400, $this->translate('Invalid CSRF token.'));
        }

        $targetId = $this->sanitizeUserId($params['target_user_id'] ?? null);
        if (!$targetId) {
            return $this->errorResponse(
                Response::STATUS_CODE_400,
                $this->translate('A valid target user id is required.')
            );
        }

        $targetUser = $this->entityManager->find(User::class, $targetId);
        if (!$targetUser instanceof User) {
            return $this->errorResponse(
                Response::STATUS_CODE_404,
                $this->translate('The requested user was not found.')
            );
        }

        try {
            $this->impersonationService->startImpersonation($targetUser, $this->getIpAddress());
        } catch (PermissionDeniedException $exception) {
            $message = $exception->getMessage() !== ''
                ? $this->translate($exception->getMessage())
                : $this->translate('You are not allowed to impersonate this user.');
            $this->messenger()->addError($message);
            return $this->errorResponse(Response::STATUS_CODE_403, $message);
        } catch (\RuntimeException $exception) {
            $message = $this->translate($exception->getMessage());
            $this->messenger()->addError($message);
            return $this->errorResponse(Response::STATUS_CODE_409, $message);
        }

        $displayName = $targetUser->getName() ?: $targetUser->getEmail();
        $this->messenger()->addSuccess(sprintf($this->translate('You are now impersonating %s.'), $displayName));

        return $this->redirect()->toRoute('admin');
    }

    public function endAction()
    {
        $request = $this->getRequest();
        if (!$request->isPost()) {
            return $this->methodNotAllowed();
        }

        $params = $this->params()->fromPost();
        $params = is_array($params) ? $params : [];
        $csrfToken = $params['csrf'] ?? null;
        if (!is_string($csrfToken)
            || !$this->impersonationService->isCsrfTokenValid(ImpersonationService::CSRF_END, $csrfToken)
        ) {
            $this->impersonationService->recordCsrfFailure('end', $this->getIpAddress());
            return $this->errorResponse(Response::STATUS_CODE_400, $this->translate('Invalid CSRF token.'));
        }

        try {
            $this->impersonationService->endImpersonation($this->getIpAddress());
        } catch (PermissionDeniedException $exception) {
            $message = $exception->getMessage() !== ''
                ? $this->translate($exception->getMessage())
                : $this->translate('No impersonation session is active.');
            $this->messenger()->addError($message);
            return $this->errorResponse(Response::STATUS_CODE_403, $message);
        } catch (\RuntimeException $exception) {
            $message = $this->translate($exception->getMessage());
            $this->messenger()->addError($message);
            return $this->errorResponse(Response::STATUS_CODE_500, $message);
        }

        $this->messenger()->addSuccess(
            $this->translate('Impersonation ended. You have been restored as administrator.')
        );

        return $this->redirect()->toRoute('admin/default', [
            'controller' => 'user',
            'action' => 'browse',
        ]);
    }

    private function sanitizeUserId($raw): ?int
    {
        if (!is_int($raw) && !is_string($raw)) {
            return null;
        }
        if ($raw === '') {
            return null;
        }

        $filtered = filter_var($raw, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        return $filtered !== false ? (int) $filtered : null;
    }

    private function getIpAddress(): string
    {
        return $this->clientIpAddress->resolve($this->getRequest());
    }

    private function errorResponse(int $statusCode, string $message)
    {
        $response = $this->getResponse();
        $response->setStatusCode($statusCode);
        $response->setContent($message);
        return $response;
    }

    private function methodNotAllowed()
    {
        $response = $this->errorResponse(Response::STATUS_CODE_405, $this->translate('Method not allowed.'));
        $response->getHeaders()->addHeaderLine('Allow', 'POST');
        return $response;
    }
}
