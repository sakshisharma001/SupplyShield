# SYNTHETIC BENIGN SAMPLE - csv reader helper
import csv
import io


def read_rows(text):
    return list(csv.DictReader(io.StringIO(text)))
