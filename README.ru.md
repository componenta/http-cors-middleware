# Componenta HTTP CORS Middleware

PSR-15 middleware для CORS на PHP 8.4+. Пакет реализует серверную часть CORS-протокола Fetch с консервативной политикой **default deny**.

CORS определяет, может ли JavaScript в браузере прочитать cross-origin ответ. CORS **не является** аутентификацией, авторизацией или защитой от CSRF. Простой cross-origin запрос с запрещённым Origin всё ещё может дойти до приложения — браузер лишь не отдаст ответ вызывающему скрипту.

## Установка

```bash
composer require componenta/http-cors-middleware
```

Пакету нужен PSR-17 `ResponseFactoryInterface`.

## Безопасная конфигурация

По умолчанию не разрешён ни один origin:

```php
$config = new CorsConfiguration(
    allowedOrigins: ['https://app.example.com'],
    allowedMethods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token'],
    exposedHeaders: ['X-Request-Id'],
    allowCredentials: true,
    maxAge: 600,
);
```

Opaque origin `null` запрещён во всех режимах. Sandboxed documents и другие opaque-origin contexts могут намеренно сформировать `Origin: null`, поэтому такое значение нельзя считать надёжной allowlist-идентичностью.

При `allowCredentials=true` разрешены только точные HTTP(S) origins; дополнительно отклоняется `*`.

Поэтому произвольный origin нельзя отразить одновременно с `Access-Control-Allow-Credentials: true`.

Без credentials допускается `*`. Он намеренно не включает opaque origin `null`, и `null` нельзя добавить в `allowedOrigins`.

## Разбор Origin

Origin разбирается как serialized origin, а не как произвольный URL:

```text
http://host[:port]
https://host[:port]
```

Userinfo, path, query, fragment, некорректные hosts и порт 0 запрещены. Scheme/host приводятся к нижнему регистру, стандартные порты 80/443 удаляются.

Для приватных ресурсов разрешены только точные HTTP(S) origins. Wildcard поддоменов вида `https://*.example.com` запрещён во всех режимах: dangling или менее доверенный sibling host может превратить такую policy в непреднамеренный cross-origin доступ. Используйте exact allowlist. Единственный wildcard — полный `*` для намеренно публичных ресурсов без credentials.

> **Обновление до v3.0:** wildcard-поддомены удалены. При переходе с v2 замените каждую запись вида `https://*.example.com` на явный список доверенных origins.

## Preflight

Preflight перехватывается только для `OPTIONS` с `Origin` и `Access-Control-Request-Method`.

Requested method и имена headers проверяются по HTTP token/field-name grammar. Сопоставление HTTP methods регистрозависимое по RFC 9110; регистр custom method сохраняется без нормализации. Malformed или запрещённый preflight получает 403 и не передаётся application handler.

При успехе возвращается 204 с CORS headers.

`Authorization` является CORS non-wildcard request header. Поэтому при `allowedHeaders: ['*']` middleware возвращает его явно, а не полагается на `Access-Control-Allow-Headers: *`.

## Credentials

Credentialed CORS должен быть явным:

```php
new CorsConfiguration(
    allowedOrigins: ['https://app.example.com'],
    allowedMethods: ['POST'],
    allowedHeaders: ['Content-Type', 'Authorization'],
    exposedHeaders: ['X-Request-Id'],
    allowCredentials: true,
);
```

`Access-Control-Expose-Headers: *` с credentials запрещён, потому что Fetch трактует `*` в credential mode как literal value, а не wildcard.

## Совместимость с legacy Private Network Access

`allowPrivateNetwork` оставлен для совместимости со старым preflight-механизмом Private Network Access (PNA). Legacy PNA требует точный non-opaque origin. Запрос `Access-Control-Request-Private-Network: true` при выключенном compatibility mode получает 403, а ответ варьируется по этому заголовку, когда он влияет на результат.

Актуальный Local Network Access (LNA) заменяет старую PNA-модель на browser permission. Поэтому `allowPrivateNetwork` **не является** текущей LNA-авторизацией или security boundary; обычная авторизация и CSRF-защита остаются обязательными.

## Владение CORS headers

Middleware удаляет CORS headers, возвращённые downstream handler, и строит их заново только из централизованной policy. Это не позволяет обработчику случайно или намеренно обойти policy через `Access-Control-Allow-Origin: *`.

## Кэширование

Обычные ответы получают `Vary: Origin`. Preflight также варьируется по:

- `Access-Control-Request-Method`;
- `Access-Control-Request-Headers`;
- `Access-Control-Request-Private-Network`, когда он влияет на результат.

Если ответ уже содержит `Vary: *`, он остаётся `Vary: *`.

## Проверка качества

GitHub Actions проверяет:

- PHP 8.4 и 8.5;
- lowest/highest dependency sets;
- `composer validate --strict`;
- `composer audit`;
- PHPStan level max по `src` и `tests`;
- PHPUnit regression tests.

Нормативная модель CORS определяется WHATWG Fetch Living Standard. HTTP syntax/cache semantics — RFC 9110, origin semantics — RFC 6454.

Список разрешённых методов применяется также к фактическим ответам, а не только к preflight. Запрос при этом может быть выполнен приложением, но ответ не содержит разрешающих CORS-заголовков. IPv6-адреса origin сравниваются в каноническом представлении; в разрешённом ответе отражается проверенное исходное значение Origin.

Middleware определяет разрешающие CORS-заголовки как для ответов приложения, так и для собственных ответов фабрики. `Vary` preflight включает заголовок запроса Private Network даже при его отсутствии или отключённой поддержке.

## Переход на 4.x

Пакет требует `componenta/http` 2.x для Origin и проверки HTTP-методов. Используйте `Componenta\Http\Origin::fromSerialized()` и передавайте этот тип в `allowsOrigin()`. Общий разбор сериализует IPv6 по WHATWG и отклоняет неоднозначные числовые имена хостов. Список разрешённых методов применяется к preflight и фактическим ответам.

Фабрика ответа должна создавать пустой 204. Middleware удаляет из успешного preflight заголовки фрейминга тела и сохраняет остальные метаданные. При пустом списке запрошенных полей заголовок `Access-Control-Request-Headers` следует опустить.

В CI ветки используют проверенный исходник HTTP 2 через временный Composer-манифест. Релизные проверки и прогоны тегов используют опубликованные зависимости.
