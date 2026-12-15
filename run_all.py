import subprocess
import sys

def run_step(title, command):
    print("\n" + "=" * 72)
    print(f"RUNNING: {title}")
    print("=" * 72)
    result = subprocess.run(command)
    if result.returncode != 0:
        print(f"[ERROR] Step failed: {title}")
        sys.exit(result.returncode)

if __name__ == "__main__":
    # 1. Run automated unit tests & CRT benchmark
    run_step("1. Digital Evidence Vault Tests & CRT Benchmark", [sys.executable, "test_vault.py"])

    # 2. Run the 3 RSA Heist Attack Demonstrations
    run_step("2. The RSA Heist: 3 Attack Demonstrations", [sys.executable, "attacks.py"])

    # 3. Launch the Interactive Web Frontend
    print("\n" + "=" * 72)
    print("3. Launching Interactive Digital Evidence Vault Web App...")
    print("=" * 72)
    subprocess.run([sys.executable, "-m", "streamlit", "run", "app.py"])