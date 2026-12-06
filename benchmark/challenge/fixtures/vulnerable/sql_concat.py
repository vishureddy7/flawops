def search(db, term):
    query = "SELECT id FROM projects WHERE name = " + term
    return db.execute(query)
