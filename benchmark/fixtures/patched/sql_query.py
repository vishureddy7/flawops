def search_projects(connection, name: str):
    return connection.execute("SELECT id FROM projects WHERE name = ?", (name,)).fetchall()
