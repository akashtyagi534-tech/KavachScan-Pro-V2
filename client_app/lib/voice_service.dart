import 'dart:convert';
import 'package:audioplayers/audioplayers.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_tts/flutter_tts.dart';
import 'package:http/http.dart' as http;
import 'package:speech_to_text/speech_recognition_result.dart';
import 'package:speech_to_text/speech_to_text.dart';

class KavachVoiceService extends ChangeNotifier {
  final FlutterTts _tts = FlutterTts();
  final AudioPlayer _player = AudioPlayer();
  final SpeechToText _stt = SpeechToText();

  bool _ttsReady = false;
  bool _sttReady = false;
  bool _playingAudioBytes = false;

  bool isSpeaking = false;
  bool isPaused = false;
  bool isListening = false;
  String liveTranscript = '';
  String lastSpokenText = '';
  String voiceModeLabel = 'Neural Indian Male (hi-IN)';

  KavachVoiceService() {
    _initTts();
    _player.onPlayerComplete.listen((_) {
      _playingAudioBytes = false;
      isSpeaking = false;
      isPaused = false;
      notifyListeners();
    });
  }

  Future<void> _initTts() async {
    try {
      await _tts.setLanguage("hi-IN");
      await _tts.setPitch(0.95);
      await _tts.setSpeechRate(0.48); // Natural conversational speed (~0.95x human pace)
      await _tts.setVolume(1.0);

      try {
        final voices = await _tts.getVoices;
        if (voices is List) {
          Map<String, String>? picked;
          for (final v in voices) {
            if (v is Map) {
              final locale = (v["locale"] ?? "").toString().toLowerCase();
              final name = (v["name"] ?? "").toString().toLowerCase();
              if ((locale.contains("hi-in") ||
                      locale.contains("hi_in") ||
                      locale.contains("en-in") ||
                      locale.contains("en_in")) &&
                  (name.contains("madhur") ||
                      name.contains("prabhat") ||
                      name.contains("hemant") ||
                      name.contains("male") ||
                      name.contains("hid") ||
                      name.contains("hie") ||
                      name.contains("in-x"))) {
                picked = {
                  "name": v["name"].toString(),
                  "locale": v["locale"].toString(),
                };
                break;
              }
            }
          }
          if (picked != null) {
            await _tts.setVoice(picked);
          }
        }
      } catch (_) {}

      _tts.setStartHandler(() {
        isSpeaking = true;
        isPaused = false;
        notifyListeners();
      });
      _tts.setCompletionHandler(() {
        isSpeaking = false;
        isPaused = false;
        notifyListeners();
      });
      _tts.setCancelHandler(() {
        isSpeaking = false;
        isPaused = false;
        notifyListeners();
      });
      _tts.setPauseHandler(() {
        isPaused = true;
        notifyListeners();
      });
      _tts.setContinueHandler(() {
        isPaused = false;
        isSpeaking = true;
        notifyListeners();
      });
      _ttsReady = true;
    } catch (_) {}
  }

  Future<void> speakText({
    required String apiBase,
    required String text,
    bool preferCloudNativeVoice = true,
  }) async {
    final clean = text.trim();
    if (clean.isEmpty) return;
    await stopSpeaking();
    lastSpokenText = clean;
    isSpeaking = true;
    isPaused = false;
    notifyListeners();

    if (preferCloudNativeVoice) {
      try {
        final res = await http
            .post(
              Uri.parse("$apiBase/api/ai/tts"),
              headers: {"Content-Type": "application/json"},
              body: jsonEncode({"text": clean, "voice": "Charon"}),
            )
            .timeout(const Duration(seconds: 12));
        if (res.statusCode == 200) {
          final data = jsonDecode(res.body) as Map<String, dynamic>;
          final b64 = (data["audio_base64"] ?? "").toString();
          if (data["mode"] == "gemini_native_audio" && b64.isNotEmpty) {
            final bytes = base64Decode(b64);
            _playingAudioBytes = true;
            voiceModeLabel = "Gemini Native Indian Male Voice";
            notifyListeners();
            await _player.play(BytesSource(bytes));
            return;
          }
        }
      } catch (_) {}
    }

    voiceModeLabel = "Neural Indian Male (hi-IN)";
    if (!_ttsReady) await _initTts();
    try {
      await _tts.speak(clean);
    } catch (_) {
      isSpeaking = false;
      notifyListeners();
    }
  }

  Future<void> pauseOrResume(String apiBase) async {
    if (_playingAudioBytes) {
      if (isPaused) {
        await _player.resume();
        isPaused = false;
        isSpeaking = true;
      } else if (isSpeaking) {
        await _player.pause();
        isPaused = true;
      }
      notifyListeners();
      return;
    }
    if (isSpeaking && !isPaused) {
      await _tts.pause();
      isPaused = true;
      notifyListeners();
    } else if (lastSpokenText.isNotEmpty) {
      await speakText(apiBase: apiBase, text: lastSpokenText);
    }
  }

  Future<void> replayLast(String apiBase) async {
    if (lastSpokenText.isNotEmpty) {
      await speakText(apiBase: apiBase, text: lastSpokenText);
    }
  }

  Future<void> stopSpeaking() async {
    try {
      if (_playingAudioBytes) {
        await _player.stop();
        _playingAudioBytes = false;
      }
      await _tts.stop();
    } catch (_) {}
    isSpeaking = false;
    isPaused = false;
    notifyListeners();
  }

  Future<bool> startListening({
    required void Function(String partial) onPartial,
    required void Function(String finalWords) onFinal,
    void Function(String error)? onError,
  }) async {
    await stopSpeaking();
    try {
      if (!_sttReady) {
        _sttReady = await _stt.initialize(
          onStatus: (status) {
            if (status == 'done' || status == 'notListening') {
              isListening = false;
              notifyListeners();
            }
          },
          onError: (err) {
            isListening = false;
            notifyListeners();
            if (onError != null) onError(err.errorMsg);
          },
        );
      }
      if (!_sttReady) {
        if (onError != null) {
          onError("Microphone permission or speech recognizer unavailable.");
        }
        return false;
      }

      liveTranscript = '';
      isListening = true;
      notifyListeners();

      await _stt.listen(
        localeId: 'hi_IN',
        listenOptions: SpeechListenOptions(
          partialResults: true,
          listenMode: ListenMode.dictation,
        ),
        onResult: (SpeechRecognitionResult result) {
          liveTranscript = result.recognizedWords;
          notifyListeners();
          onPartial(result.recognizedWords);
          if (result.finalResult && result.recognizedWords.trim().isNotEmpty) {
            isListening = false;
            notifyListeners();
            onFinal(result.recognizedWords.trim());
          }
        },
      );
      return true;
    } catch (e) {
      isListening = false;
      notifyListeners();
      if (onError != null) onError(e.toString());
      return false;
    }
  }

  Future<void> stopListening() async {
    try {
      await _stt.stop();
    } catch (_) {}
    isListening = false;
    notifyListeners();
  }

  @override
  void dispose() {
    _tts.stop();
    _player.dispose();
    _stt.cancel();
    super.dispose();
  }
}
