import subprocess

def display(value):
    return subprocess.run(["echo", value], shell=False)
