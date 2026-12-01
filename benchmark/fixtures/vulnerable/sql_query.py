def search_projects(connection, name: str):
    return connection.execute(f"SELECT id FROM projects WHERE name = '{name}'").fetchall()
