# Creates .venv and downloads every dependency in requirements.txt again.
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --no-cache-dir --force-reinstall -r requirements.txt
