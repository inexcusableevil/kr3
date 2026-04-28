# Control Work #3

Единый FastAPI-проект, который покрывает задания 6.1-6.5, 7.1, 8.1 и 8.2:
- Basic Auth для `GET /login`
- JWT-аутентификация для `POST /login`
- регистрация пользователей с ролями
- RBAC для защищённых эндпоинтов
- защита `/docs` в `DEV` и отключение документации в `PROD`
- SQLite для `users` и `todos`
- CRUD для `todos`

## Установка

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

## Запуск

```bash
source .venv/bin/activate
uvicorn app:app --reload
```

## Переменные окружения

- `MODE=DEV|PROD`
- `DOCS_USER` и `DOCS_PASSWORD` для доступа к `/docs` в `DEV`
- `JWT_SECRET` для подписи токенов
- `JWT_ACCESS_TOKEN_EXPIRE_MINUTES`
- `DATABASE_PATH`

## Проверка ключевых эндпоинтов

Регистрация:

```bash
curl -X POST http://127.0.0.1:8000/register \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"qwerty123","role":"user"}'
```

Basic Auth:

```bash
curl -u alice:qwerty123 http://127.0.0.1:8000/login
```

JWT-логин:

```bash
curl -X POST http://127.0.0.1:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"qwerty123"}'
```

Создание Todo:

```bash
curl -X POST http://127.0.0.1:8000/todos \
  -H "Content-Type: application/json" \
  -d '{"title":"Buy groceries","description":"Milk, eggs, bread"}'
```

Чтение Todo:

```bash
curl http://127.0.0.1:8000/todos/1
```

Обновление Todo:

```bash
curl -X PUT http://127.0.0.1:8000/todos/1 \
  -H "Content-Type: application/json" \
  -d '{"title":"Buy groceries","description":"Milk, eggs, bread","completed":true}'
```

Удаление Todo:

```bash
curl -X DELETE http://127.0.0.1:8000/todos/1
```

Доступ к защищённому ресурсу:

```bash
curl http://127.0.0.1:8000/protected_resource \
  -H "Authorization: Bearer <access_token>"
```

Проверка `/docs` в `DEV`:

```bash
curl -u valid_user:valid_password http://127.0.0.1:8000/docs
```
