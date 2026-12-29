"""Voice echo: record a message, see it as text, hear it back in the DECtalk voice."""
import io

import dectalkTTS
import speech_recognition as sr
from flask import Flask, jsonify, render_template, request, send_file

app = Flask(__name__)


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.post("/transcribe")
def transcribe():
    recognizer = sr.Recognizer()
    with sr.AudioFile(request.files["audio"]) as source:
        audio = recognizer.record(source)
    return jsonify(text=recognizer.recognize_google(audio))


@app.post("/speak")
def speak():
    dectalkTTS.dectalk(request.json["text"], "speech.wav")
    with open("speech.wav", "rb") as handle:
        return send_file(io.BytesIO(handle.read()), mimetype="audio/wav")


if __name__ == "__main__":
    app.run()
