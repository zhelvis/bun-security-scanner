# AGENTS.md — правила работы с bun-security-scanner

Сканер безопасности для `bun install`: проверяет пакеты через OSV API и возвращает
`Bun.Security.Advisory[]`. Пакет публикуется в npm как `@zhelvis/bun-security-scanner`.
Основной вход — `src/index.ts`; OSV-клиент генерируется в `src/client`.

## Команды

```bash
bun install
bun run generate     # генерирует src/client; нужен до lint/test/build
bun run fmt:check
bun run lint         # type-aware (oxlint + tsgolint): ловит и ошибки типов
bun run test
bun run build        # rolldown -> dist/
```

- Только Bun. `npm`/`npx` в командах и документации — ошибка.
- Отдельный `tsc --noEmit` не нужен: `bun run lint` уже проверяет типы через
  `typeAware`/`typeCheck`. `typescript` в devDependencies держится ради
  `@hey-api/openapi-ts`, которому нужен JS API компилятора (в TS 7 его нет).
- Перед PR прогонять тот же набор, что и CI (`.github/workflows/ci.yml`).
- `src/client` генерируется и лежит в `.gitignore`: не редактировать руками и не
  коммитить. В CI генерация запускается до lint/test/build.
- Тесты не ходят в сеть: OSV мокируется через `createScanner({ fetch })`, записи
  лежат в `test/fixtures`.
- `dist/` не коммитится.

## Архитектура

- `src/index.ts` — экспорт `scanner` и оркестрация скана.
- `openapi-ts.config.ts` — генерация клиента из OSV OpenAPI
  (`https://osv.dev/docs/osv_service_v1.swagger.json`).
- `rolldown.config.ts` — сборка ESM; `valibot` и `node:path` вынесены в external.
- Конфиг сканера: `bun-security-scanner.json`; путь переопределяется через
  `BSS_CONFIG_PATH`.
- `valibot` — валидация конфига и ответов; `typescript` — peer-зависимости.

## Инварианты

- **Fail-closed.** Ошибка OSV API, сети, пагинации или невалидный конфиг должны
  блокировать установку, а не возвращать пустой список.
- **Пагинация OSV.** `querybatch` может вернуть `next_page_token` для отдельных
  запросов. Повторный запрос делается только для этих запросов с их `page_token`;
  соответствие «пакет → уязвимости» сохраняется.
- **Привязка advisory.** Пакет в advisory берётся из запроса, а не из `affected[0]`.
- **Severity.** Дефолтный порог блокировки — `high`; неизвестная severity — `warn`;
  `MAL-*` всегда `critical`; CVSS v3 и v4 поддерживаются.
- **Конфиг.** `excludes` сохраняет текущий формат; новые поля (`block`, `onUnknown`)
  валидируются и документируются в README.
- **Секреты.** API-ключи только в `.secrets/` (gitignored) или env; в конфигах —
  ссылки `{file:...}` / `{env:...}`.

## Git и PR

- Ветка `type/имя`, коммиты в Conventional Commits.
- В PR указывать `Closes #N`.
- Язык репозитория — английский: заголовки и тела issues, тексты PR, сообщения
  коммитов, комментарии в коде, `README.md`.
- CI обязан оставаться зелёным: он проверяет генерацию, формат, lint (он же
  проверяет типы), тесты и сборку.
- Не коммитить `src/client`, `dist`, `.secrets`, `*.tgz`.

## Документация

- `README.md` — источник правды по использованию и конфигу.
- Актуальный план работ — в открытых GitHub issues.
- Не дублировать один и тот же факт в нескольких документах.

## OpenCode

- `opencode.jsonc` подключает провайдера Sense AI; ключ читается из
  `.secrets/llm-key` через `{file:...}`.
- `.secrets/` в `.gitignore`: ключ не коммитится и не вставляется в тексты.
