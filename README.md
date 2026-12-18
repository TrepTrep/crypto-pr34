# ПР № 3–4. Симетричне, асиметричне та гібридне шифрування

Консольний прототип для Linux і macOS. Працює з одним файлом за команду. Дані залишаються локально. Проєкт використовує бібліотеку Python cryptography. Власні формати контейнерів призначені для навчання.

## Як перевірити роботу за кілька хвилин

Потрібні Python 3.12 і pip. Відкрийте термінал у каталозі проєкту.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python sample_check.py
python demo.py
python -m unittest discover -s tests -v
python validate.py results
```

Сценарій sample_check.py перевіряє [файл із додатка до завдання](data/sample.txt) розміром 18 байтів. [Порівняння з навчальним прикладом](docs/course-sample.md) пояснює зміни у CLI та форматах. [Протокол перевірки](results/sample.json) містить чотири збіги й два випадки відмови.

Окрема демонстрація demo.py виконує справжні обробники CLI у тимчасовій папці. Лише запит пароля замінено автоматичною відповіддю з випадковим секретом. Чотири способи повертають початкові байти. Серед 27 викликів є 9 очікуваних відмов. Код виходу демо дорівнює 0, якщо всі очікування виконані. Після завершення тимчасові ключі й файли видаляються.

| Завдання | Реалізація | Що перевірити |
|---|---|---|
| AES, цілісність і ротація | [sym.py](sym.py), [vault.py](vault.py) | [Правила роботи з ключами](docs/keys.md) |
| RSA-OAEP, RSA-PSS та PEM | [asym.py](asym.py) | [Формати і межі](docs/formats.md) |
| Передавання ключа AES | [hybrid.py](hybrid.py) | [Приклад 27 викликів](results/demo.json) |
| Вимірювання | [bench.py](bench.py), [validate.py](validate.py) | [Таблиці й висновки](docs/performance.md), [75 серій](results/summary.csv), [657 вимірів](results/raw.csv) |
| CLI та журнал | [cli.py](cli.py), [logger.py](logger.py) | [Журнал](results/audit-example.jsonl), [25 тестів](results/tests.txt) |

## Ручна демонстрація

Запускайте приклад один раз у новій папці проєкту. Для повтору виберіть нові імена вихідних файлів. CLI запитує пароль сховища приховано. При першій ініціалізації підтвердьте його. Для ключів у прикладі використовуйте той самий довгий випадковий пароль сховища. Мінімум 12 байтів є технічним обмеженням. Не вводьте пароль через параметри команди.

### AES та ротація

```bash
mkdir -p work
cp data/sample.txt work/note.txt
python cli.py sym new --bits 256
python cli.py sym enc --mode gcm -i work/note.txt -o work/gcm.enc
python cli.py sym enc --mode cbc -i work/note.txt -o work/cbc.enc
python cli.py sym status
python cli.py sym rotate --bits 256
python cli.py sym dec -i work/gcm.enc -o work/gcm.txt
python cli.py sym dec -i work/cbc.enc -o work/cbc.txt
cmp work/note.txt work/gcm.txt
cmp work/note.txt work/cbc.txt
```

Після ротації старі файли все ще читаються за ID ключа в заголовку. Щоб оновити захист старого файла, розшифруйте його в захищеному середовищі й зашифруйте у новий файл активним ключем. Перевірте відновлення перед архівуванням попередньої версії.

### RSA і окремий підпис

```bash
python cli.py rsa gen --bits 3072 --name receiver
python cli.py rsa gen --bits 3072 --name author
python cli.py rsa export --name receiver -o work/receiver.pem
python cli.py rsa export --name author -o work/author.pem
python cli.py rsa enc --public work/receiver.pem -i work/note.txt -o work/rsa.enc
python cli.py rsa dec --name receiver -i work/rsa.enc -o work/rsa.txt
cmp work/note.txt work/rsa.txt
python cli.py rsa sign --name author -i work/note.txt -o work/note.sig
python cli.py rsa verify --public work/author.pem -i work/note.txt --signature work/note.sig
```

### Гібридна передача

```bash
python cli.py hybrid enc --public work/receiver.pem -i work/note.txt -o work/packet.enc
python cli.py rsa sign --name author -i work/packet.enc -o work/packet.sig
python cli.py rsa verify --public work/author.pem -i work/packet.enc --signature work/packet.sig && \
python cli.py hybrid dec --name receiver -i work/packet.enc -o work/received.txt
cmp work/note.txt work/received.txt
```

Публічний ключ відправника та одержувача слід перевіряти незалежним каналом. Передайте одержувачу тільки контейнер і відокремлений підпис. У разі невірного підпису оператор && зупиняє виконання. Успішний cmp завершується з кодом 0 без виводу. Підпис потрібний, якщо важливе підтвердження авторства.

### Повторні вимірювання

```bash
python cli.py bench --dest run-01 --repeats 9
python validate.py run-01
```

Папка призначення має бути новою. Результати залежать від обладнання та навантаження. Автоматична перевірка [.github/workflows/verify.yml](.github/workflows/verify.yml) запускає тести й демонстрацію, повторює виміри та перевіряє статистику з обох наборів.

## Вихід і обмеження

Команди повертають JSON. Поле ms охоплює весь виклик, зокрема введення пароля, а crypto_ms вимірює власне шифрування, дешифрування, підпис або перевірку. Коди виходу 0 і 2 означають відповідно успіх та відмову. Перевірте [журналювання й обробку винятків](docs/errors.md).

Обмеження прототипу становить 32 МіБ відкритих даних. Програма працює в пам’яті одного процесу. Вона не забезпечує захисту на скомпрометованому комп’ютері, апаратної ізоляції, автоматичної перевірки сертифікатів чи гарантованого стирання пам’яті.
