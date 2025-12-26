# Python Bytecode Viewer Script
# Use this to decompile .pyc files (for learning purposes only)

import dis
import marshal
import sys

def view_pyc(pyc_file):
    """
    View the contents of a .pyc file (compiled Python bytecode).
    
    Usage: python view_bytecode.py path/to/file.pyc
    """
    try:
        with open(pyc_file, 'rb') as f:
            # Skip the magic number and timestamp (first 16 bytes in Python 3.7+)
            f.read(16)
            
            # Load the code object
            code = marshal.load(f)
            
            # Disassemble the bytecode
            print(f"\n{'='*60}")
            print(f"Bytecode for: {pyc_file}")
            print(f"{'='*60}\n")
            dis.dis(code)
            
    except Exception as e:
        print(f"Error reading .pyc file: {e}")
        print("\nNote: .pyc files are compiled Python bytecode (binary).")
        print("They are not meant to be read as text.")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python view_bytecode.py <file.pyc>")
        print("\nExample:")
        print('python view_bytecode.py "E:\\Git hub\\web-testing-\\WebScanPro\\modules\\__pycache__\\crawler.cpython-313.pyc"')
    else:
        view_pyc(sys.argv[1])
