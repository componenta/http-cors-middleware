<?php

declare(strict_types=1);

namespace Componenta\Http\Middleware\Cors\Tests;

use Componenta\Http\Middleware\Cors\CorsConfiguration;
use Componenta\Http\Origin;
use PHPUnit\Framework\TestCase;

final class PolicyIndexTest extends TestCase
{
    public function testNormalizedPolicyKeepsExactMatchingSemantics(): void
    {
        $config = new CorsConfiguration(
            allowedOrigins: ['HTTPS://EXAMPLE.TEST:443', 'https://example.test:8443'],
            allowedMethods: ['GET', 'custom'],
            allowedHeaders: ['Authorization', 'X-Custom'],
        );
        foreach (['https://example.test', 'https://example.test:8443'] as $value) {
            $origin = Origin::fromSerialized($value);
            self::assertNotNull($origin);
            self::assertTrue($config->allowsOrigin($origin));
        }
        foreach (['https://example.test:', 'https://example.test:+443', 'https://example.test:65536', 'https://example.test:443:443'] as $invalid) {
            self::assertNull(Origin::fromSerialized($invalid));
        }
        foreach (['http://example.test', 'https://example.test:8444', 'null'] as $value) {
            $origin = Origin::fromSerialized($value);
            self::assertNotNull($origin);
            self::assertFalse($config->allowsOrigin($origin));
        }
        self::assertTrue($config->allowsMethod('custom'));
        self::assertFalse($config->allowsMethod('CUSTOM'));
        self::assertTrue($config->allowsHeaders(['authorization', 'X-CUSTOM']));
        self::assertFalse($config->allowsHeaders(['X-Other']));
    }
}
