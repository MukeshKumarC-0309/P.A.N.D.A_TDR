import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from dotenv import load_dotenv

load_dotenv()

sys.stdout.reconfigure(encoding="utf-8")
sys.stderr.reconfigure(encoding="utf-8")

from crewai import Crew

from panda_tdr.crews.windows_crew import (
    summarize_failed_logins_task,
    windows_failed_login_analyst,
)


def main():
    crew = Crew(
        agents=[windows_failed_login_analyst],
        tasks=[summarize_failed_logins_task],
        verbose=True,
    )
    result = crew.kickoff()
    print("\n===== FINAL CREW OUTPUT =====")
    print(result)


if __name__ == "__main__":
    main()
