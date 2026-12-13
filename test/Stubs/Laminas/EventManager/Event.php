<?php

declare(strict_types=1);

namespace Laminas\EventManager;

class Event
{
    private $target;
    private array $params;
    public function __construct($name = null, $target = null, array $params = [])
    {
        $this->target = $target;
        $this->params = $params;
    }
    public function getTarget()
    {
        return $this->target;
    }
    public function getParam($name, $default = null)
    {
        return $this->params[$name] ?? $default;
    }
}
