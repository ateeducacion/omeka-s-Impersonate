<?php

declare(strict_types=1);

namespace ImpersonateTest;

/**
 * Minimal PSR-3-like recorder used to assert audit events and their context.
 */
final class RecordingLogger
{
    /** @var array<int, array{level: string, message: string, context: array}> */
    public array $records = [];
    /** Runs before each record; may inspect state or throw to simulate a failing logger. */
    public ?\Closure $beforeRecord = null;

    public function info($message, array $context = []): void
    {
        $this->record('info', $message, $context);
    }

    public function notice($message, array $context = []): void
    {
        $this->record('notice', $message, $context);
    }

    public function warning($message, array $context = []): void
    {
        $this->record('warning', $message, $context);
    }

    public function error($message, array $context = []): void
    {
        $this->record('error', $message, $context);
    }

    private function record(string $level, $message, array $context): void
    {
        if ($this->beforeRecord) {
            ($this->beforeRecord)();
        }
        // The message is "<event> <json payload>"; split it so tests can
        // assert the event and the payload that a file log actually persists.
        [$event, $json] = array_pad(explode(' ', (string) $message, 2), 2, '');
        $this->records[] = [
            'level' => $level,
            'message' => (string) $message,
            'event' => $event,
            'payload' => json_decode($json, true),
            'context' => $context,
        ];
    }
}
