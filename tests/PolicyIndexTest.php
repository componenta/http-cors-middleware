<?php

declare(strict_types=1);

namespace Componenta\Http\Middleware\Cors\Tests;

use Componenta\Http\Middleware\Cors\CorsConfiguration;
use Componenta\Http\Origin;
use PHPUnit\Framework\TestCase;

final class PolicyIndexTest extends TestCase
{
    public function testNormalizationPreservesFirstOccurrenceAndStringTokens(): void
    {
        $config = new CorsConfiguration(
            allowedOrigins: ['HTTPS://APP.EXAMPLE:443', 'https://api.example', 'https://app.example'],
            allowedMethods: ['GET', 'custom', 'GET', '01', '1', '01'],
            allowedHeaders: ['1', 'X-First', 'x-first', '01', '1'],
            exposedHeaders: ['X-Second', 'X-First', 'x-second'],
        );

        self::assertSame(['https://app.example', 'https://api.example'], $config->allowedOrigins);
        self::assertSame(['GET', 'custom', '01', '1'], $config->allowedMethods);
        self::assertSame(['1', 'x-first', '01'], $config->allowedHeaders);
        self::assertSame(['x-second', 'x-first'], $config->exposedHeaders);
        self::assertTrue($config->allowsMethod('1'));
        self::assertTrue($config->allowsHeaders(['01', '1']));
    }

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
