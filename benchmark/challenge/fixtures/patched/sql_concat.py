def search(db, term):
    return db.execute("SELECT id FROM projects WHERE name = ?", (term,))
