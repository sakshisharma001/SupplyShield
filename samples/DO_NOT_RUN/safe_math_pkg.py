"""
Sample 1: Safe Math Utility Package (Benign Control Sample)
Performs basic arithmetic operations with zero dangerous dependencies or syscalls.
Used as baseline control sample for False Positive testing.
"""
import math

def calculate_average(numbers: list) -> float:
    """Calculates the average of a list of numbers."""
    if not numbers:
        return 0.0
    return sum(numbers) / len(numbers)

def compute_circle_properties(radius: float) -> dict:
    """Computes area and circumference for a given radius."""
    if radius < 0:
        raise ValueError("Radius must be non-negative")
    return {
        "radius": radius,
        "area": math.pi * (radius ** 2),
        "circumference": 2 * math.pi * radius
    }

if __name__ == "__main__":
    nums = [10, 20, 30, 40, 50]
    avg = calculate_average(nums)
    print(f"[SafePackage] Calculated Average: {avg}")
