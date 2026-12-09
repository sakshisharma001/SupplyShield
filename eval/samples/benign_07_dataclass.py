# SYNTHETIC BENIGN SAMPLE - dataclass model
from dataclasses import dataclass


@dataclass
class Item:
    name: str
    count: int = 1
