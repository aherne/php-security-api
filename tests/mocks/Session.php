<?php
namespace Test\Lucinda\WebSecurity\mocks;

/** In-memory consumer implementation: tests do not need native PHP sessions. */
final class Session implements \Lucinda\WebSecurity\Session
{
    public array $data = [];
    public bool $active = true;
    public bool $canRegenerate = true;
    public int $rotations = 0;

    public function isStarted(): bool { return $this->active; }
    public function get(string $key): mixed { return $this->data[$key] ?? null; }
    public function set(string $key, mixed $value): void { $this->data[$key] = $value; }
    public function clear(): void { $this->data = []; }
    public function regenerateID(): bool { $this->rotations++; return $this->canRegenerate; }
}
