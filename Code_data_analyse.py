import pandas as pd

# Чтение JSON-файлов с использованием  pandas
df = pd.read_json('botsv1.json', lines=True)

# Удаляем дублирующиеся строки
df.drop_duplicates(inplace=True)

# Преобразуем столбцы дат и времени в нужный формат
df['timestamp'] = pd.to_datetime(df['_time'], format='%Y-%m-%d %H:%M:%S.%f')

# Очищаем лишние пробелы и символы в строказ
for col in df.select_dtypes(include=['object']).columns:
    df[col] = df[col].apply(lambda x: str(x).strip() if isinstance(x, str) else x)

# Проверка типов данных
df.info()

# Фильтрация записей с нужными событиями (ошибки входа и эскалация прав)
suspicious_win_events = df[(df['eventtype'].isin(['windows_logon_failed', 'windows_right_adjustment']))]

# Подсчет количества подозрительных событий
suspicious_win_events_count = suspicious_win_events.groupby('eventtype').size().reset_index(name='Count')
suspicious_win_events_count.sort_values(by='Count', ascending=False)

# Выбираем записи DNS-запросов
dns_logs = df[df['eventtype'].isin(['dns_query', 'dns_beaconing'])]

# Группируем по доменным именам и считаем количество запросов
dns_requests = dns_logs.groupby('QueryName')['QueryName'].agg(['count'])
dns_requests.sort_values(by='count', ascending=False)

# Отфильтруем  редкие домены, потенциально подозрительные
rare_dns_queries = dns_requests[dns_requests['count'] <= 10]

import seaborn as sns
import matplotlib.pyplot as plt

# График для WinEventLog
plt.figure(figsize=(10, 6))
sns.barplot(data=suspicious_win_events_count.head(10), x='eventtype', y='Count')
plt.title("Топ-10 подозрительных событий WinEventLog")
plt.xlabel("Тип события")
plt.ylabel("Количество")
plt.show()

# График для DNS-запросов
plt.figure(figsize=(10, 6))
sns.barplot(data=dns_requests.reset_index().head(10), x='QueryName', y='count')
plt.title("Топ-10 подозрительных DNS-запросов")
plt.xlabel("Доменное имя")
plt.ylabel("Количество запросов")
plt.xticks(rotation=45)
plt.show()

import seaborn as sns
import matplotlib.pyplot as plt

# График для WinEventLog
plt.figure(figsize=(10, 6))
sns.barplot(data=suspicious_win_events_count.head(10), x='eventtype', y='Count')
plt.title("Топ-10 подозрительных событий WinEventLog")
plt.xlabel("Тип события")
plt.ylabel("Количество")

# Сохраняем график в файл PNG
plt.savefig('top_win_events.png', dpi=300, bbox_inches='tight')

# Показываем график
plt.show()

# График для DNS-запросов
plt.figure(figsize=(10, 6))
sns.barplot(data=dns_requests.reset_index().head(10), x='QueryName', y='count')
plt.title("Топ-10 подозрительных DNS-запросов")
plt.xlabel("Доменное имя")
plt.ylabel("Количество запросов")
plt.xticks(rotation=45)

# Сохраняем второй график в файл PNG
plt.savefig('top_dns_queries.png', dpi=300, bbox_inches='tight')

# Опять показываем график (не обязательно)
plt.show()
