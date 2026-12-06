import tempfile
def save_report(data):
    path = tempfile.mktemp()
    with open(path, "w") as stream:
        stream.write(data)
