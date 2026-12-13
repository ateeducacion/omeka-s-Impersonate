<?php

declare(strict_types=1);

namespace Impersonate;

use Impersonate\Controller\ImpersonationController;
use Impersonate\Http\ClientIpAddress;
use Impersonate\Permissions\RoleHierarchy;
use Impersonate\Service\ActiveImpersonationGrants;
use Impersonate\Service\ImpersonationService;
use Laminas\EventManager\Event;
use Laminas\EventManager\SharedEventManagerInterface;
use Laminas\Mvc\MvcEvent;
use Laminas\ServiceManager\ServiceLocatorInterface;
use Laminas\View\Renderer\PhpRenderer;
use Omeka\Entity\User;
use Omeka\Module\AbstractModule;

class Module extends AbstractModule
{
    public const DEFAULT_MINIMUM_ROLE = 'global_admin';

    /**
     * Runs before Omeka's controller ACL check (priority 1000) and before the
     * controller itself, but after routing, which decides whether the request
     * uses the session or an API key.
     */
    public const REVALIDATION_PRIORITY = 2000;

    private bool $switchStyleAdded = false;

    public function getConfig()
    {
        return include __DIR__ . '/config/module.config.php';
    }

    public function onBootstrap(MvcEvent $event): void
    {
        parent::onBootstrap($event);
        $services = $event->getApplication()->getServiceManager();
        $acl = $services->get('Omeka\\Acl');

        // Keep the controller routes in sync with the configured minimum role.
        // Roles below it are denied explicitly: Omeka grants site_admin a blanket
        // allow that would otherwise reach the start action. The service still
        // performs its own authorization check.
        $minimumRole = RoleHierarchy::normalizeMinimumRole(
            $services->has('Omeka\\Settings')
                ? $services->get('Omeka\\Settings')->get('impersonate_min_role')
                : null
        );
        $allowed = RoleHierarchy::rolesAtLeast($minimumRole);
        foreach ($allowed as $role) {
            $this->controllerRule($acl, 'allow', $role, 'start');
        }
        foreach (array_diff(RoleHierarchy::configurableRoles(), $allowed) as $role) {
            $this->controllerRule($acl, 'deny', $role, 'start');
        }
        // Any authenticated role must be able to end an impersonation,
        // including roles without access to the rest of the admin interface.
        $acl->allow(null, ImpersonationController::class, 'end');

        $event->getApplication()->getEventManager()->attach(
            MvcEvent::EVENT_DISPATCH,
            [$this, 'revalidateImpersonation'],
            self::REVALIDATION_PRIORITY
        );

        // Omeka triggers no event when a module is deactivated, but it flushes
        // the module entity: see onFlush().
        $services->get('Omeka\\EntityManager')->getEventManager()->addEventListener('onFlush', $this);
    }

    /**
     * Revokes every active impersonation grant when this module is being
     * deactivated, so reactivating it cannot revive those impersonations.
     */
    public function onFlush(): void
    {
        $unitOfWork = $this->getServiceLocator()->get('Omeka\\EntityManager')->getUnitOfWork();
        foreach ($unitOfWork->getScheduledEntityUpdates() as $entity) {
            if ($entity instanceof \Omeka\Entity\Module
                && $entity->getId() === __NAMESPACE__
                && !$entity->isActive()
            ) {
                $this->grants($this->getServiceLocator())->revokeAll();
            }
        }
    }

    private function grants(ServiceLocatorInterface $services): ActiveImpersonationGrants
    {
        return new ActiveImpersonationGrants($services->get('Omeka\\Connection'));
    }

    /**
     * Re-checks an active impersonation before every session-authenticated
     * request is dispatched, and audits impersonation requests that Omeka's
     * ACL is about to reject.
     */
    public function revalidateImpersonation(MvcEvent $event)
    {
        $routeMatch = $event->getRouteMatch();
        // Key-authenticated API requests use a non-persistent identity that is
        // independent of the session, so there is nothing to revalidate.
        if (!$routeMatch || $routeMatch->getParam('__KEYAUTH__')) {
            return null;
        }

        $services = $this->getServiceLocator();
        /** @var ImpersonationService $impersonation */
        $impersonation = $services->get(ImpersonationService::class);
        $ipAddress = ClientIpAddress::fromSetting(
            $services->get('Omeka\\Settings')->get('impersonate_trusted_proxies')
        )->resolve($event->getRequest());

        try {
            $signedOut = $impersonation->enforceSessionInvariants($ipAddress);
        } catch (\Throwable $exception) {
            // The cleanup failed and the session was destroyed (or could not
            // even be destroyed): the request must never reach a controller.
            $response = $event->getResponse();
            $response->setStatusCode(500);
            $response->setContent('The session could not be secured. Please sign in again.');
            return $response;
        }
        if ($signedOut) {
            if ($routeMatch->getParam('__ADMIN__')) {
                // Omeka's own login redirect ran while the identity was still
                // valid. The login route is not an admin route, so this cannot loop.
                $response = $event->getResponse();
                $response->getHeaders()->addHeaderLine(
                    'Location',
                    $event->getRouter()->assemble([], ['name' => 'login'])
                );
                $response->setStatusCode(302);
                return $response;
            }
            return null;
        }

        if ($routeMatch->getParam('controller') === ImpersonationController::class) {
            $action = (string) $routeMatch->getParam('action');
            if (!$services->get('Omeka\\Acl')->userIsAllowed(ImpersonationController::class, $action)) {
                $impersonation->recordAccessDenied($action, $ipAddress);
            }
        }
        return null;
    }

    private function controllerRule($acl, string $type, string $role, string $privilege): void
    {
        if (method_exists($acl, 'hasRole') && !$acl->hasRole($role)) {
            // Omeka versions differ in their registered roles (e.g. legacy "super").
            return;
        }
        $acl->$type($role, ImpersonationController::class, $privilege);
    }

    public function install(ServiceLocatorInterface $serviceLocator): void
    {
        // Set default settings
        $settings = $serviceLocator->get('Omeka\\Settings');
        if ($settings->get('impersonate_min_role') === null) {
            $settings->set('impersonate_min_role', self::DEFAULT_MINIMUM_ROLE);
        }
        if ($settings->get('impersonate_trusted_proxies') === null) {
            $settings->set('impersonate_trusted_proxies', '');
        }
    }

    public function uninstall(ServiceLocatorInterface $serviceLocator): void
    {
        // The module creates no tables; only its impersonation grants are removed.
        $this->grants($serviceLocator)->revokeAll();
    }

    public function getConfigForm(\Laminas\View\Renderer\PhpRenderer $renderer)
    {
        $services = $this->getServiceLocator();
        $settings = $services->get('Omeka\\Settings');
        $current = RoleHierarchy::normalizeMinimumRole($settings->get('impersonate_min_role'));
        $roles = RoleHierarchy::configurableRoleLabels();
        $html = '<div class="field">'
            . '<label for="impersonate-min-role">'
            . $renderer->escapeHtml(
                $renderer->translate('Minimum role that can impersonate')
            )
            . '</label>'
            . '<div class="inputs">'
            . '<select name="impersonate[min_role]" id="impersonate-min-role">';
        foreach ($roles as $value => $label) {
            $selected = $value === $current ? ' selected' : '';
            $html .= '<option value="' . $renderer->escapeHtmlAttr($value) . '"' . $selected . '>'
                . $renderer->escapeHtml($renderer->translate($label)) . '</option>';
        }
        $html .= '</select>'
            . '<p class="explanation">'
            . $renderer->escapeHtml(
                $renderer->translate(
                    'Users with this role or higher can impersonate lower roles.'
                )
            )
            . '</p>'
            . '</div></div>';

        $trustedProxies = $settings->get('impersonate_trusted_proxies');
        $trustedProxies = ClientIpAddress::normalizeSetting($trustedProxies);
        $html .= '<div class="field">'
            . '<label for="impersonate-trusted-proxies">'
            . $renderer->escapeHtml($renderer->translate('Trusted reverse proxies'))
            . '</label>'
            . '<div class="inputs">'
            . '<input type="text" name="impersonate[trusted_proxies]" id="impersonate-trusted-proxies"'
            . ' value="' . $renderer->escapeHtmlAttr($trustedProxies) . '">'
            . '<p class="explanation">'
            . $renderer->escapeHtml(
                $renderer->translate(
                    'Comma-separated IP addresses or CIDR ranges of reverse proxies whose '
                    . 'X-Forwarded-For header is trusted. Leave empty to always use the direct '
                    . 'connection address.'
                )
            )
            . '</p>'
            . '</div></div>';
        return $html;
    }

    public function handleConfigForm(\Laminas\Mvc\Controller\AbstractController $controller)
    {
        $request = $controller->getRequest();
        if (!method_exists($request, 'getPost')) {
            return;
        }
        // getPost() with no name returns a Laminas Parameters object, not an array.
        $params = $request->getPost('impersonate', []);
        if (!is_array($params)) {
            $params = [];
        }
        $services = $this->getServiceLocator();
        $settings = $services->get('Omeka\\Settings');
        $settings->set(
            'impersonate_min_role',
            RoleHierarchy::normalizeMinimumRole($params['min_role'] ?? null)
        );
        $settings->set(
            'impersonate_trusted_proxies',
            ClientIpAddress::normalizeSetting($params['trusted_proxies'] ?? '')
        );
    }

    public function attachListeners(SharedEventManagerInterface $sharedEventManager): void
    {
        $sharedEventManager->attach('*', 'view.layout', [$this, 'injectImpersonationBanner']);
        $sharedEventManager->attach(
            'Omeka\\Controller\\Admin\\User',
            'view.browse.actions',
            [$this, 'renderSwitchAction']
        );
        $sharedEventManager->attach(
            'Omeka\\Controller\\Admin\\User',
            'view.browse.after',
            [$this, 'renderSwitchForm']
        );
        $sharedEventManager->attach(
            'Omeka\\Controller\\LoginController',
            'user.login',
            [$this, 'discardImpersonationOnLogin']
        );
        $sharedEventManager->attach(
            'Omeka\\Controller\\LoginController',
            'user.logout',
            [$this, 'revokeImpersonationOnLogout']
        );
    }

    /**
     * Omeka triggers user.logout before destroying the session: the grant of
     * an impersonation in this session is revoked first.
     */
    public function revokeImpersonationOnLogout(): void
    {
        $services = $this->getServiceLocator();
        $ipAddress = ClientIpAddress::fromSetting(
            $services->get('Omeka\\Settings')->get('impersonate_trusted_proxies')
        )->resolve($services->get('Application')->getRequest());
        $services->get(ImpersonationService::class)->revokeOnLogout($ipAddress);
    }

    /**
     * A fresh login starts a new identity: impersonation state left in the
     * session by a previous identity must not survive it.
     */
    public function discardImpersonationOnLogin(): void
    {
        $this->getServiceLocator()->get(ImpersonationService::class)->discardImpersonationState();
    }

    /**
     * Adds a server-rendered POST control to a row of Admin > Users. The
     * service decides who may be impersonated; nothing is inferred client-side.
     */
    public function renderSwitchAction(Event $event): void
    {
        $view = $event->getTarget();
        $resource = $event->getParam('resource');
        if (!$view instanceof PhpRenderer || !is_object($resource) || !method_exists($resource, 'id')) {
            return;
        }

        $services = $this->getServiceLocator();
        /** @var ImpersonationService $impersonation */
        $impersonation = $services->get(ImpersonationService::class);
        $target = $services->get('Omeka\\EntityManager')->find(User::class, (int) $resource->id());
        if (!$target instanceof User || !$impersonation->canImpersonate($target)) {
            return;
        }

        if (!$this->switchStyleAdded) {
            $this->switchStyleAdded = true;
            $view->headStyle()->appendStyle(
                '.impersonate-switch-button{background:none;border:0;padding:0;'
                . 'color:inherit;cursor:pointer;font:inherit;}'
            );
        }
        echo $view->partial('impersonate/admin/impersonation/switch-action', [
            'targetId' => (int) $target->getId(),
        ]);
    }

    /**
     * The row buttons submit one form rendered after the list. The list sits
     * inside Omeka's batch form, and the HTML parser drops a form nested in
     * another: the first row's button would submit the batch form instead.
     */
    public function renderSwitchForm(Event $event): void
    {
        $view = $event->getTarget();
        if (!$this->switchStyleAdded || !$view instanceof PhpRenderer) {
            return;
        }
        echo $view->partial('impersonate/admin/impersonation/switch-form', [
            'csrfToken' => $this->getServiceLocator()->get(ImpersonationService::class)
                ->getCsrfToken(ImpersonationService::CSRF_START),
        ]);
    }

    public function injectImpersonationBanner(Event $event): void
    {
        $view = $event->getTarget();
        if (!$view instanceof PhpRenderer) {
            return;
        }

        /** @var ImpersonationService $impersonation */
        $impersonation = $this->getServiceLocator()->get(ImpersonationService::class);

        // The return control must be available everywhere while impersonating,
        // including public pages where the impersonated role has no admin access.
        if ($impersonation->isImpersonating()) {
            $layout = $view->layout();
            $bannerHtml = $view->partial('impersonate/admin/impersonation/banner', [
                'impersonatedUser' => $impersonation->getImpersonatedUser(),
                'originalAdmin' => $impersonation->getOriginalAdmin(),
                'endToken' => $impersonation->getCsrfToken(ImpersonationService::CSRF_END),
            ]);
            // Prepend into content so it's rendered, then move it to the very top
            $layout->content = $bannerHtml . $layout->content;
            $moveTop = <<<'JS'
            (function($){
              $(function(){
                var b = $('.impersonate-banner').first();
                if (!b.length) return;
                var flex = $('div.flex').first();
                if (flex.length) {
                  flex.before(b);
                } else {
                  $('body').prepend(b);
                }
              });
            })(jQuery);
            JS;
            $view->inlineScript()->appendScript($moveTop);
        }
    }
}
