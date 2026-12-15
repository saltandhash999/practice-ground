# Отчёт по лабораторной работе: Broken Access Control (Pygoat v3)

## 1. Цель работы
Изучить уязвимость **Broken Access Control** на примере лабораторного стенда Pygoat v3 (`broken_access_lab`), воспроизвести эксплуатацию вручную, найти уязвимые участки кода и проверить их статическим анализатором Semgrep.

## 2. Описание стенда
- **Приложение:** Pygoat v3 (Flask), развёрнуто на виртуальной машине в Yandex Cloud.
- **Каталог лаборатории:** `~/pygoat/dockerized_labs/broken_access_lab`
- **Основные файлы:**
  - `main.py` — логика маршрутов `/`, `/lab`, `/lab/login`, `/health`
  - `templates/lab.html` — форма входа
  - `templates/result.html` — страница вывода результата (в т.ч. секретного ключа)

## 3. Изучение поведения системы

### 3.1. Исходные учётные данные
На странице `/lab` доступна форма входа. Обычный пользователь: `jack:jacktheripper`. Вход успешный.
<img width="1268" height="467" alt="Screenshot 2026-12-15 212536" src="https://github.com/user-attachments/assets/a1870036-14c5-46b6-bc09-af2309e08108" />


### 3.2. Наблюдение за Cookie
После успешного входа под `jack` сервер устанавливает cookie:
admin=0; max-age=200
Значение `0` означает отсутствие прав администратора.
<img width="1907" height="876" alt="Screenshot 2026-12-15 212720" src="https://github.com/user-attachments/assets/b48a84a9-6d9b-4b2a-a44b-931235273e89" />


### 3.3. Ручная эксплуатация
1. Войти как `jack:jacktheripper`.
2. Открыть DevTools → Application → Cookies.
3. Изменить значение cookie `admin` с `0` на `1`.
4. Обновить страницу `/lab/login`.
5. Сервер возвращает ответ:
Welcome Admin! Secret key: ADMIN_KEY_123

<img width="1915" height="870" alt="Screenshot 2026-12-15 212800" src="https://github.com/user-attachments/assets/3302e563-1717-49fd-b5a8-d0c2b7cecbce" />


**Вывод:** права администратора определяются исключительно по значению клиентского cookie. Подделка cookie приводит к обходу контроля доступа и утечке секретного ключа. Это классический пример Broken Access Control (OWASP A01:2021).

## 4. Анализ исходного кода

### Файл `main.py`

**Уязвимая строка 35:**
<img width="1065" height="282" alt="image" src="https://github.com/user-attachments/assets/c5b2599f-c240-4dda-93b3-c59c7cd7d86d" />

Причина: проверка роли выполняется по неподписанному cookie, полностью контролируемому клиентом. Проверка осуществляется до аутентификации и без серверной валидации сессии.

Уязвимая строка 60:
<img width="1251" height="92" alt="image" src="https://github.com/user-attachments/assets/841f1339-5f8e-4246-9ab6-a063b253b428" />

Причина: роль сохраняется в неподписанном cookie без шифрования и привязки к серверной сессии.

Дополнительные слабости:

· строка 6: app.secret_key = os.urandom(24) — ключ меняется при каждом перезапуске;
<img width="957" height="300" alt="Screenshot 2026-12-15 214115" src="https://github.com/user-attachments/assets/822c9dd8-538e-4412-b940-1fff5af30fa1" />

· строки 17–20: пароли захардкожены в открытом виде;
<img width="925" height="182" alt="image" src="https://github.com/user-attachments/assets/31a44000-ed1c-430a-891f-1504b0da0c94" />

· строка 70: debug=True при host="0.0.0.0" — небезопасная конфигурация для эксплуатации.
<img width="867" height="60" alt="image" src="https://github.com/user-attachments/assets/1be3c01f-1f3b-47a2-9efb-da446ff06250" />


Проверка в Semgrep Playground

5.1. Использованные правила

Через Semgrep Playground были проверены правила из реестра, отфильтрованные по:

· Language: Python
· Category: security / OWASP Top 10
· Ключевые слова: authorization, access control, cookie, flask

В частности, использовалось правило avoid_app_run_with_bad_host из набора для Flask.

5.2. Результат

Semgrep обнаружил 1 совпадение:

· main.py, строка 70 — app.run(host='0.0.0.0', port=8080, debug=True)
· Сообщение: Running flask app with host 0.0.0.0 could expose the server publicly.
· Категория: CWE-668, OWASP A01:2021 Broken Access Control / A01:2025 Broken Access Control

<img width="1902" height="872" alt="Screenshot 2026-12-15 214944" src="https://github.com/user-attachments/assets/63327662-47f0-46b3-aa38-0a4bdae9b749" />


Готовые правила реестра не обнаружили ключевую уязвимость (строки 35 и 60). Для её обнаружения требуется кастомное правило.

Выводы
Уязвимость Broken Access Control воспроизведена вручную: подмена cookie admin=0 на admin=1 даёт доступ к секретному ключу ADMIN_KEY_123.
Ключевые уязвимые строки: main.py:35 (проверка прав по cookie) и main.py:60 (установка неподписанного cookie с ролью).
Статический анализ Semgrep выявил сопутствующую проблему конфигурации (debug=True, 0.0.0.0), но не обнаружил логическую уязвимость автоматически — это подчёркивает ограничение готовых правил и необходимость кастомных правил под конкретную бизнес-логику.

Рекомендации по устранению:
· хранить признак роли на сервере (сессия, подписанный JWT, БД);
· запрещать доступ по умолчанию;
· проверять права на каждом уровне приложения;
· включить CSRF-защиту для формы входа;
· отключить debug=True в продакшене.
