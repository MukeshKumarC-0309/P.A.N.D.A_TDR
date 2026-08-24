import os

from crewai import LLM

gemini_llm = LLM(
    model="gemini/gemini-flash-lite-latest",
    api_key=os.getenv("GEMINI_API_KEY"),
)
