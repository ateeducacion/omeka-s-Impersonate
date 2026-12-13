<?php

declare(strict_types=1);

namespace Laminas\Session;

use ArrayAccess;
use Laminas\Session\Storage\ArrayStorage;

class Container implements ArrayAccess
{
    private static ?SessionManager $defaultManager = null;
    private string $name;
    private SessionManager $manager;

    public function __construct(string $name, ?SessionManager $manager = null)
    {
        if ($manager === null) {
            throw new \InvalidArgumentException('Container requires a SessionManager in the test environment.');
        }

        $this->name = $name;
        $this->manager = $manager;
        $storage = $this->manager->getStorage();
        if (!$storage->offsetExists($this->name)) {
            $storage->offsetSet($this->name, []);
        }
    }

    public static function setDefaultManager(?SessionManager $manager = null): void
    {
        self::$defaultManager = $manager;
    }

    public static function getDefaultManager(): SessionManager
    {
        return self::$defaultManager ??= new SessionManager();
    }

    #[\ReturnTypeWillChange]
    public function offsetExists($offset): bool
    {
        return array_key_exists($offset, $this->getNamespace());
    }

    #[\ReturnTypeWillChange]
    public function offsetGet($offset)
    {
        $namespace = $this->getNamespace();
        return $namespace[$offset] ?? null;
    }

    #[\ReturnTypeWillChange]
    public function offsetSet($offset, $value): void
    {
        $storage = $this->manager->getStorage();
        $namespace = $storage->offsetGet($this->name);
        $namespace[$offset] = $value;
        $storage->offsetSet($this->name, $namespace);
    }

    #[\ReturnTypeWillChange]
    public function offsetUnset($offset): void
    {
        $storage = $this->manager->getStorage();
        $namespace = $storage->offsetGet($this->name);
        unset($namespace[$offset]);
        $storage->offsetSet($this->name, $namespace);
    }

    public function getArrayCopy(): array
    {
        return $this->getNamespace();
    }

    public function setExpirationSeconds($seconds, $vars = null): void
    {
        // Record the requested TTL so tests can assert that the framework
        // configured expiration. Actual expiry is a laminas-session concern and
        // is not emulated by this stub (laminas-session is not a dependency).
        $storage = $this->manager->getStorage();
        $namespace = $storage->offsetGet($this->name);
        $namespace['__expiration_seconds'] = (int) $seconds;
        $storage->offsetSet($this->name, $namespace);
    }

    public function getExpirationSeconds(): ?int
    {
        $namespace = $this->getNamespace();
        return isset($namespace['__expiration_seconds'])
            ? (int) $namespace['__expiration_seconds']
            : null;
    }

    /**
     * Returns by reference, like Laminas' AbstractContainer, so writes such as
     * `$container->tokenList[$id] = $token` (Laminas' Csrf validator) land in
     * the session storage that other containers and resets see.
     */
    public function &__get(string $name)
    {
        $namespace = &$this->manager->getStorage()[$this->name];
        if (!array_key_exists($name, $namespace)) {
            $missing = null;
            return $missing;
        }
        return $namespace[$name];
    }

    public function __set(string $name, $value): void
    {
        $storage = $this->manager->getStorage();
        $ns = $storage->offsetGet($this->name);
        $ns[$name] = $value;
        $storage->offsetSet($this->name, $ns);
    }

    public function __isset(string $name): bool
    {
        $ns = $this->getNamespace();
        return array_key_exists($name, $ns);
    }

    public function __unset(string $name): void
    {
        $storage = $this->manager->getStorage();
        $ns = $storage->offsetGet($this->name);
        unset($ns[$name]);
        $storage->offsetSet($this->name, $ns);
    }

    private function getNamespace(): array
    {
        /** @var ArrayStorage $storage */
        $storage = $this->manager->getStorage();
        return (array) $storage->offsetGet($this->name);
    }
}
