import sqlite3

conn = sqlite3.connect("sent_proxies.db")
cursor = conn.cursor()
cursor.execute("DELETE FROM dead_cache WHERE url LIKE 'http%'")
conn.commit()
deleted = cursor.rowcount
conn.close()

print(f"Cleared {deleted} site entries from dead cache.")
