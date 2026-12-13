<?php

declare(strict_types=1);

namespace Impersonate\Log;

/**
 * Emits structured impersonation audit events through an optional PSR-3 logger.
 *
 * The message is the event name followed by the payload as JSON, because
 * Omeka's file writer formats only `%timestamp% %priorityName% (%priority%):
 * %message%` and drops the PSR-3 context. The same payload is also passed as
 * context for loggers that do store it.
 *
 * Only whitelisted scalar context keys are forwarded, so CSRF tokens, session
 * IDs, passwords, cookies, authorization headers and raw request payloads can
 * never reach the log even if a caller passes them by mistake.
 */
final class ImpersonationAuditLogger
{
    private const CONTEXT_KEYS = [
        'operation',
        'outcome',
        'reason',
        'original_admin_id',
        'target_user_id',
        'current_user_id',
        'original_role',
        'current_role',
        'target_role',
        'ip',
    ];

    /** @var object|null */
    private $logger;

    public function __construct(?object $logger = null)
    {
        $this->logger = $logger;
    }

    public function info(string $event, array $context = []): void
    {
        $this->write('info', $event, $context);
    }

    public function notice(string $event, array $context = []): void
    {
        $this->write('notice', $event, $context);
    }

    public function warning(string $event, array $context = []): void
    {
        $this->write('warning', $event, $context);
    }

    public function error(string $event, array $context = []): void
    {
        $this->write('error', $event, $context);
    }

    private function write(string $level, string $event, array $context): void
    {
        if ($this->logger === null) {
            return;
        }

        $payload = [
            'event' => $event,
            'timestamp' => gmdate(DATE_ATOM),
        ];
        foreach (self::CONTEXT_KEYS as $key) {
            if (!array_key_exists($key, $context) || $context[$key] === null) {
                continue;
            }
            $value = $context[$key];
            if (is_scalar($value)) {
                $payload[$key] = $value;
            }
        }

        $methods = [$level];
        if ($level === 'warning') {
            $methods[] = 'warn';
        }
        if ($level === 'error') {
            $methods[] = 'err';
        }
        foreach ($methods as $method) {
            if (method_exists($this->logger, $method)) {
                try {
                    $json = json_encode(
                        $payload,
                        JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR
                    );
                    $this->logger->{$method}($event . ' ' . $json, $payload);
                } catch (\Throwable $exception) {
                    // Audit logging is best-effort and must never interrupt an
                    // identity transition or leave it half-applied.
                }
                return;
            }
        }
    }
}
