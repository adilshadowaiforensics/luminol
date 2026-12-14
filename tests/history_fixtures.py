"""Build synthetic browser databases; never opens an existing profile."""
from pathlib import Path
from datetime import datetime, timezone
import os
import sqlite3

def history(path, urls=('https://chatgpt.com/',), engine='chromium', encoding='UTF-8', title='', unvisited=()):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute("PRAGMA encoding='" + encoding + "'")
    if engine == 'chromium':
        db.executescript('CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT); CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER,visit_time INTEGER);')
        for i, url in enumerate(tuple(urls) + tuple(unvisited), 1):
            db.execute('INSERT INTO urls VALUES(?,?,?)', (i,url,title))
            if i <= len(urls): db.execute('INSERT INTO visits VALUES(?,?,?)', (i,i,13300000000000000))
    else:
        db.executescript('CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT); CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id INTEGER,visit_date INTEGER);')
        for i, url in enumerate(tuple(urls) + tuple(unvisited), 1):
            db.execute('INSERT INTO moz_places VALUES(?,?,?)', (i,url,title))
            if i <= len(urls): db.execute('INSERT INTO moz_historyvisits VALUES(?,?,?)', (i,i,1660000000000000))
    db.commit(); db.close()
    t = (datetime(2026,10,13,12,tzinfo=timezone.utc).timestamp() - 86400)
    os.utime(path, (t,t))
    return str(path)
