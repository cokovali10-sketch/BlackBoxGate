# BlackBoxGate — план на 14 дней

Цель: публичный MVP с воспроизводимым демо и измеренным бенчмарком атак.
Правило проекта: каждая цифра в README либо измерена скриптом в репозитории, либо удалена.

## День 0 — атакующий стенд (фундамент демо)
- [x] Симуляция CVE-2026-13341-сценария без сети (`demo.py`): отравленная запись лога → агент → попытка эксфильтрации
- [x] Режим без гейта показывает утечку; режим с гейтом — блокировку на egress + canary-алarm
- [ ] Записать сценарий в `attacks/cve-2026-13341-scenario.md` (шаги, что именно блокируется)
- [ ] Критерий приёмки: `python demo.py` зелёный, `python -m unittest discover tests` зелёный

## Дни 1–4 — прозрачный MCP-proxy + flight recorder
- [x] Python MVP прокси: stdio, пробрасывает MCP JSON-RPC, блокирует tools/call до сервера (Go-порт — фаза 2)
- [x] Запись каждого toolcall/события в append-only лог с hash-chain (blackboxgate/recorder.py)
- [x] Верификатор лога офлайн: `python -m blackboxgate verify audit.jsonl`, экспорт JSONL
- [x] Первый живой клиент: flashcard-mcp сервер за прокси (tests/live_probe.py); FORGE MCP — следующий
- Приёмка: лог верифицируется; transform_client_message покрыт тестами (benign forward / attack → error)

## Дни 5–8 — identity, capabilities, pinning, canary
- [x] Подписанные capability-токены (HMAC, scope: инструменты + egress-домены, expiry)
- [x] Hash-pinning определений тулов; изменение описания = блок (rug-pull сценарий в бенчмарке)
- [x] Egress-allowlist по умолчанию deny
- [x] Canary-креды: значение-ловушка в outbound-аргументах блокируется политикой
- [x] Брокер кредов MVP: vault://ref → секрет только серверной стороне; в журнал пишется ref, не секрет (BBG-007)
- Приёмка: 8/8 атак набора заблокировано, 0 false positives (python -m blackboxgate bench)

## Дни 9–12 — траекторный policy-движок + HITM
- [x] Правила на уровне плана: «прочитал секрет → отправил наружу» блокируется (policy.evaluate, secret_read_before)
- [x] Реестр правил BBG-001..BBG-007 в policy.py; каждое решение несёт rule_id
- [x] Атакующий набор расширен до 61 атаки + 12 benign (attacks/scenarios.py, генератор вариантов)
- [x] Human-in-the-middle: деструктивные тулы требуют апрува через approval_callback гейта
- [ ] Rust-движок политик + sandbox-ограничения (фаза 3)
- [x] Go-порт прокси (go-proxy/): egress/canary/capability/destructive + hash-chain recorder, go test зелёные
- Приёмка: атаки набора не проходят дальше заблокированного шага; апрув-гейт работает в демо

## Дни 13–14 — бенчмарк, демо, публикация
- [x] Публичный набор 61 атаки + 12 benign (attacks/) с раннером: ASR 0%, FP 0%, ~0.09 мс/сценарий
- [x] Таблица результатов в README — только измеренные цифры
- [x] Демо-сценарий docs/DEMO.md (реальный вывод); видео/GIF — при записи с экрана
- [ ] Статья: воспроизведение CVE-паттерна на своей инфраструктуре + «почему LLM не охраняет сам себя»
- [x] Публикация: GitHub https://github.com/cokovali10-sketch/BlackBoxGate (CI success, топики mcp/ai-security/prompt-injection)
- [ ] Hacker News, dev.to, Product Hunt (после статьи)
- Приёмка: CI зелёный на чистом окружении; бенчмарк воспроизводим одной командой

## Портфолио-упаковка (цель, ради которой всё это)
- Один флагман вместо ещё одного мелкого репо: экосистема CoreEDR/SpectreShield/ThreatForge/Qorvex/Helix/FORGE в одной системе
- Закреп в GitHub-профиле; метрики выше; живой Pages-сайт проекта с демо

## Риски и честность
- Не обещать «полную» защиту от prompt injection — обещать ограничение ущерба и доказуемый аудит
- Все секреты в демо/тестах — явные canary-фикстуры с префиксом CANARY-
- Если бенчмарк хуже цели — публикуем фактические цифры и удаление ложных заявлений
