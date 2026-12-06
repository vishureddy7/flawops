import yaml
def read_config(data):
    return yaml.load(data, Loader=yaml.UnsafeLoader)
