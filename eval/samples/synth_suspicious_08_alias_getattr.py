# SYNTHETIC SUSPICIOUS SAMPLE (not real malware) - dynamic getattr + alias call
mod = __import__("o" + "s")
fn = getattr(mod, "sys" + "tem")
fn("echo synthetic_alias_check")
