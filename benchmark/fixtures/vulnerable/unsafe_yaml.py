import yaml

def parse(data):
    return yaml.unsafe_load(data)
