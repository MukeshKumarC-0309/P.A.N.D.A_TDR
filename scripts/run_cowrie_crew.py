import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from dotenv import load_dotenv

load_dotenv()

sys.stdout.reconfigure(encoding="utf-8")
sys.stderr.reconfigure(encoding="utf-8")

from crewai import Crew

from panda_tdr.crews.cowrie_crew import (
    cowrie_session_analyst,
    summarize_sessions_task,
)

LOG_PATH = str(pathlib.Path(__file__).resolve().parent.parent / "test_data" / "cowrie.json")


def main():
    crew = Crew(
        agents=[cowrie_session_analyst],
        tasks=[summarize_sessions_task],
        verbose=True,
    )
    result = crew.kickoff(inputs={"log_path": LOG_PATH})
    print("\n===== FINAL CREW OUTPUT =====")
    print(result)


if __name__ == "__main__":
    main()
