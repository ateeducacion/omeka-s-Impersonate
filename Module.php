<?php

declare(strict_types=1);

namespace Impersonate;

use Impersonate\Http\ClientIpAddress;
use Impersonate\Permissions\RoleHierarchy;
use Impersonate\Service\ImpersonationService;
use Laminas\EventManager\Event;
use Laminas\EventManager\SharedEventManagerInterface;
use Laminas\Mvc\MvcEvent;
use Laminas\ServiceManager\ServiceLocatorInterface;
use Laminas\View\Renderer\PhpRenderer;
use Omeka\Module\AbstractModule;

class Module extends AbstractModule
{
    public const DEFAULT_MINIMUM_ROLE = 'global_admin';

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
        $acl->allow(null, \Impersonate\Controller\ImpersonationController::class, 'end');
    }

    private function controllerRule($acl, string $type, string $role, string $privilege): void
    {
        if (method_exists($acl, 'hasRole') && !$acl->hasRole($role)) {
            // Omeka versions differ in their registered roles (e.g. legacy "super").
            return;
        }
        $acl->$type($role, \Impersonate\Controller\ImpersonationController::class, $privilege);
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
        // No database changes to rollback.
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
            'Omeka\\Controller\\LoginController',
            'user.login',
            [$this, 'discardImpersonationOnLogin']
        );
    }

    /**
     * A fresh login starts a new identity: impersonation state left in the
     * session by a previous identity must not survive it.
     */
    public function discardImpersonationOnLogin(): void
    {
        $this->getServiceLocator()->get(ImpersonationService::class)->discardImpersonationState();
    }

    public function injectImpersonationBanner(Event $event): void
    {
        $view = $event->getTarget();
        if (!$view instanceof PhpRenderer) {
            return;
        }

        $services = $this->getServiceLocator();
        /** @var ImpersonationService $impersonation */
        $impersonation = $services->get(ImpersonationService::class);

        $routeMatch = null;
        if ($services->has('Application')) {
            $mvcEvent = $services->get('Application')->getMvcEvent();
            $routeMatch = $mvcEvent ? $mvcEvent->getRouteMatch() : null;
        }
        $routeName = $routeMatch ? (string) $routeMatch->getMatchedRouteName() : '';
        $isAdminRoute = strpos($routeName, 'admin') === 0;

        // Inject "switch to" controls into the users browse page when allowed.
        if ($isAdminRoute && $impersonation->currentUserCanManage()) {
            $switchText = $view->translate('switch to');
            $view->headStyle()->appendStyle(
                '.impersonate-switch-link{' .
                'display:inline-block;' .
                'margin-left:.4rem;' .
                'padding:.1rem .4rem;' .
                'border:1px solid #c7d2fe;' .
                'border-radius:.25rem;' .
                'background:#eef2ff !important;' .
                'color:#1f2937 !important;' .
                'cursor:pointer;' .
                'font:inherit;' .
                'font-size:.85em;' .
                'line-height:1;' .
                'text-decoration:none !important;' .
                'vertical-align:baseline;' .
                '}' .
                '.impersonate-switch-link:hover,' .
                '.impersonate-switch-link:focus{' .
                'background:#c7d2fe !important;' .
                'color:#111827 !important;' .
                'outline:none;' .
                '}' .
                '.impersonate-inline-link{' .
                'border:0;' .
                'background:transparent;' .
                'cursor:pointer;' .
                'padding:0;' .
                '}'
            );
            $startUrl = $view->url('impersonate/start');
            $startToken = $impersonation->getCsrfToken(ImpersonationService::CSRF_START);
            $js = <<<'JS'
            (function($){
              var startUrl = %%START_URL%%;
              var csrfToken = %%CSRF_TOKEN%%;
              function submitImpersonation(uid){
                var $form = $('<form/>', {method:'post', action:startUrl, 'class':'impersonate-post-form'});
                $('<input/>', {type:'hidden', name:'target_user_id', value:uid}).appendTo($form);
                $('<input/>', {type:'hidden', name:'csrf', value:csrfToken}).appendTo($form);
                $form.appendTo('body').get(0).submit();
              }
              function userIdFromHref(href){
                var match = (href || '').match(/\/admin\/user\/(\d+)(?:[\/?#]|$)/);
                return match ? parseInt(match[1], 10) : null;
              }
              function inject(){
                if (!$('body').is('.users.browse') && !/\/admin\/user\/?$/.test(window.location.pathname)) return;
                var headerLink = $('#user .user-id a.user-show');
                var me = headerLink.length ? userIdFromHref(headerLink.attr('href')) : null;
                $('table.tablesaw tbody tr').each(function(){
                  var $row = $(this);
                  if ($row.find('.impersonate-switch-link').length) return;
                  var $nameLink = $row.find('a').not('ul.actions a').filter(function(){
                    return userIdFromHref($(this).attr('href')) !== null;
                  }).first();
                  if (!$nameLink.length) return;
                  var uid = userIdFromHref($nameLink.attr('href'));
                  if (!uid || (me && uid === me)) return;
                  var name = ($nameLink.text() || '').toLowerCase();
                  if (name.indexOf('admin') !== -1 || name.indexOf('super') !== -1) return;
                  var $switch = $('<button type="button" class="impersonate-switch-link"/>')
                    .text(' · %%SWITCH_TEXT%%')
                    .on('click', function(){ submitImpersonation(uid); });
                  $nameLink.after($switch);
                  var $actions = $row.find('ul.actions');
                  if ($actions.length && !$actions.find('.impersonate-inline-link').length) {
                    var $action = $('<button type="button" class="o-icon-user impersonate-inline-link" '
                      + 'title="Impersonate"/>')
                      .on('click', function(){ submitImpersonation(uid); });
                    $('<li/>').append($action).appendTo($actions);
                  }
                });
              }
              $(inject);
              // retry a few times in case of delayed render
              var tries = 0, maxTries = 10;
              var timer = setInterval(function(){
                tries++;
                inject();
                if (tries >= maxTries) clearInterval(timer);
              }, 300);
              // Re-inject on dynamic changes
              var target = document.getElementById('content');
              if (target && 'MutationObserver' in window) {
                new MutationObserver(inject).observe(target, {childList:true, subtree:true});
              }
            })(jQuery);
            JS;
            $js = str_replace(
                ['%%SWITCH_TEXT%%', '%%START_URL%%', '%%CSRF_TOKEN%%'],
                [addslashes($switchText), json_encode($startUrl, JSON_UNESCAPED_SLASHES), json_encode($startToken)],
                $js
            );
            // Append both to maximize chances across themes
            $view->headScript()->appendScript($js);
            $view->inlineScript()->appendScript($js);
        }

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
