# SYNTHETIC BENIGN SAMPLE - text slug helper
def slugify(text):
    return "-".join(text.strip().lower().split())
