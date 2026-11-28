<?php

declare(strict_types=1);

namespace Componenta\Http\Middleware\Cors;

use Componenta\Http\HttpMethod;
use Componenta\Http\Origin;
use InvalidArgumentException;

final readonly class CorsConfiguration
{
    /** @var list<string> */
    public array $allowedOrigins;

    /** @var list<string> */
    public array $allowedMethods;

    /** @var list<string> */
    public array $allowedHeaders;

    /** @var list<string> */
    public array $exposedHeaders;

    /** @var array<array-key, true> */
    private array $originIndex;

    /** @var array<array-key, true> */
    private array $methodIndex;

    /** @var array<array-key, true> */
    private array $headerIndex;

    /**
     * @param array<array-key, mixed> $allowedOrigins
     * @param array<array-key, mixed> $allowedMethods
     * @param array<array-key, mixed> $allowedHeaders
     * @param array<array-key, mixed> $exposedHeaders
     * @param bool $allowPrivateNetwork Legacy PNA-preflight compatibility only; current LNA is permission-based.
     */
    public function __construct(
        array $allowedOrigins = [],
        array $allowedMethods = ['GET', 'POST', 'HEAD', 'OPTIONS'],
        array $allowedHeaders = [],
        array $exposedHeaders = [],
        public ?int $maxAge = null,
        public bool $allowCredentials = false,
        public bool $allowPrivateNetwork = false,
    ) {
        if ($maxAge !== null && $maxAge < 0) {
            throw new InvalidArgumentException('Access-Control-Max-Age must be non-negative.');
        }

        $this->allowedOrigins = self::normalizeOrigins($allowedOrigins);
        $this->allowedMethods = self::normalizeMethods($allowedMethods);
        $this->allowedHeaders = self::normalizeFieldNames($allowedHeaders, 'allowed request headers');
        $this->exposedHeaders = self::normalizeFieldNames($exposedHeaders, 'exposed response headers');

        $this->originIndex = array_fill_keys($this->allowedOrigins, true);
        $this->methodIndex = array_fill_keys($this->allowedMethods, true);
        $this->headerIndex = array_fill_keys($this->allowedHeaders, true);

        if ($allowCredentials) {
            foreach ($this->allowedOrigins as $origin) {
                if ($origin === '*') {
                    throw new InvalidArgumentException(
                        'Credentialed CORS requires explicit non-opaque origins; wildcards and "null" are not allowed.',
                    );
                }
            }

            if (in_array('*', $this->exposedHeaders, true)) {
                throw new InvalidArgumentException(
                    'Credentialed CORS requires explicit exposed response headers; "*" is not a wildcard.',
                );
            }
        }

        if ($allowPrivateNetwork) {
            foreach ($this->allowedOrigins as $origin) {
                if ($origin === '*') {
                    throw new InvalidArgumentException(
                        'Private Network Access requires explicit non-opaque origins.',
                    );
                }
            }
        }
    }

    public function allowsOrigin(Origin $origin): bool
    {
        return !$origin->opaque && (isset($this->originIndex['*']) || isset($this->originIndex[(string) $origin]));
    }

    public function hasOriginWildcard(): bool
    {
        return isset($this->originIndex['*']);
    }

    public function allowsMethod(string $method): bool
    {
        if (!HttpMethod::isValid($method)) {
            return false;
        }

        return isset($this->methodIndex['*']) || isset($this->methodIndex[$method]);
    }

    /**
     * @param array<array-key, mixed> $headers
     */
    public function allowsHeaders(array $headers): bool
    {
        foreach ($headers as $header) {
            if (!is_string($header) || !self::validToken($header)) {
                return false;
            }

            if (
                !isset($this->headerIndex['*'])
                && !isset($this->headerIndex[strtolower($header)])
            ) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<array-key, mixed> $origins
     * @return list<string>
     */
    private static function normalizeOrigins(array $origins): array
    {
        $normalized = [];

        foreach ($origins as $origin) {
            if (!is_string($origin) || $origin === '') {
                throw new InvalidArgumentException('Allowed origins must be non-empty strings.');
            }

            $value = self::normalizeOrigin($origin);

            if ($value === null) {
                throw new InvalidArgumentException(sprintf('Invalid CORS origin "%s".', $origin));
            }

            if (!in_array($value, $normalized, true)) {
                $normalized[] = $value;
            }
        }

        return $normalized;
    }

    private static function normalizeOrigin(string $origin): ?string
    {
        if ($origin === '*') {
            return $origin;
        }

        if ($origin === 'null') {
            return null;
        }

        $parsed = Origin::fromSerialized($origin);

        return $parsed === null ? null : (string) $parsed;
    }

    /**
     * @param array<array-key, mixed> $methods
     * @return list<string>
     */
    private static function normalizeMethods(array $methods): array
    {
        $normalized = [];

        foreach ($methods as $method) {
            if (!is_string($method) || ($method !== '*' && !HttpMethod::isValid($method))) {
                throw new InvalidArgumentException('Allowed CORS methods must be valid HTTP methods or "*".');
            }

            if (!in_array($method, $normalized, true)) {
                $normalized[] = $method;
            }
        }

        return $normalized;
    }

    /**
     * @param array<array-key, mixed> $headers
     * @return list<string>
     */
    private static function normalizeFieldNames(array $headers, string $label): array
    {
        $normalized = [];

        foreach ($headers as $header) {
            if (!is_string($header) || ($header !== '*' && !self::validToken($header))) {
                throw new InvalidArgumentException(sprintf(
                    'CORS %s must be valid HTTP field names or "*".',
                    $label,
                ));
            }

            $header = $header === '*' ? '*' : strtolower($header);

            if (!in_array($header, $normalized, true)) {
                $normalized[] = $header;
            }
        }

        return $normalized;
    }

    private static function validToken(string $value): bool
    {
        return $value !== ''
            && preg_match("@^[!#$%&'*+.^_\x60|~0-9A-Za-z-]+$@D", $value) === 1;
    }
}
