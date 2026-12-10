import re
import time
from pathlib import Path

def extract(javaFilePath: Path) -> dict[int, str]:
	sourceCode = javaFilePath.read_text(encoding="utf-8")
    
	# Example : password.charAt(0) == 'd' &&
	pattern = re.compile(r"password\.charAt\((\d+)\)\s*==\s*'(.+?)'")
    
	matches = pattern.findall(sourceCode)
	return {int(idx): char for idx, char in matches}

def unscramble(dict: dict[int, str]) -> tuple[str, float]:
	start = time.perf_counter()
	
	unscrambled = [dict[i] for i in sorted(dict.keys())]
	flagBody = "".join(unscrambled)
	
	elapsed = round(((time.perf_counter() - start) * 1000), 4)
	
	# String input = userInput.substring("picoCTF{".length(),userInput.length()-1);
	return f"picoCTF{{{flagBody}}}", elapsed

if __name__ == "__main__":
	file = Path.home() / "CTF_Project/binaries/VaultDoor1/VaultDoor1.java"
	parsed = extract(file)
	
	flag, time = unscramble(parsed)
	
	print("== VAULTDOOR1 | REGEX METHOD ==")
	print(f"Flag:               {flag}")
	print(f"Time elapsed (ms):  {time}") 
