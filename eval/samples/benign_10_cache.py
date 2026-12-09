# SYNTHETIC BENIGN SAMPLE - simple dict store
class SimpleMap:
    def __init__(self):
        self.items = {}

    def put(self, key, value):
        self.items[key] = value
