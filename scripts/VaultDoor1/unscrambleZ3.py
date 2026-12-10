import re
import time
from pathlib import Path
from z3 import BitVec, Solver, sat

def extract(javaFilePath: Path) -> dict[int, str]:
	sourceCode = javaFilePath.read_text(encoding="utf-8")
    
	# Example : password.charAt(0) == 'd' &&
	pattern = re.compile(r"password\.charAt\((\d+)\)\s*==\s*'(.+?)'")
    
	matches = pattern.findall(sourceCode)
	return {int(idx): char for idx, char in matches}

def unscramble(dict: dict[int, str]) -> tuple[str, float]:
	start = time.perf_counter()
	
	solver = Solver()
	
	# Creating 8-bit vars for Z3 solver
	flagLen = len(dict)
	flagVars = [BitVec(f"c_{i}", 8) for i in range(flagLen)]
        
	for i, char in dict.items():
		solver.add(flagVars[i] == ord(char))
        
	if solver.check() == sat:
		model = solver.model()
		flagBody = "".join(chr(model[flagVars[i]].as_long()) for i in range(flagLen))
        	
		elapsed = round(((time.perf_counter() - start) * 1000), 4)        	
	
		# String input = userInput.substring("picoCTF{".length(),userInput.length()-1);
		return f"picoCTF{{{flagBody}}}", elapsed
	
	raise ValueError("unsat")

if __name__ == "__main__":
	file = Path.home() / "CTF_Project/binaries/VaultDoor1/VaultDoor1.java"
	parsed = extract(file)
	
	flag, time = unscramble(parsed)
	
	print("== VAULTDOOR1 | Z3 METHOD ==")
	print(f"Flag:               {flag}")
	print(f"Time elapsed (ms):  {time}") 
