<?php

declare(strict_types=1);

namespace Omeka\Entity;

class Module
{
    private string $id;
    private bool $isActive;

    public function __construct(string $id, bool $isActive)
    {
        $this->id = $id;
        $this->isActive = $isActive;
    }

    public function getId()
    {
        return $this->id;
    }

    public function isActive()
    {
        return $this->isActive;
    }
}
