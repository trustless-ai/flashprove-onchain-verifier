# HARBOR roadshow

[Video](../site/dist/files/flashprove-roadshow.mp4) · [Slides](../site/dist/files/FlashProve-HARBOR.pptx) · [Subtitles](../site/dist/files/flashprove-roadshow.en.srt) · [Viewing guide and mainnet evidence](GUIDE.md)
 The renderer reads the checked-in ME Hub receipts and explorer mappings. It never signs or broadcasts transactions.

## Local build

Run from this directory on macOS with Python 3.11+, FFmpeg with libx264 and libmp3lame, and the system fonts Helvetica Neue, Avenir Next and Menlo. For slides, use Node.js with access to @oai/artifact-tool (tested with 2.8.194). That package was provided by the presentation authoring environment. The video target does not require Node.js.

```sh
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install Pillow numpy reportlab
python3 build.py deck
```

The deck uses the recorded timing snapshot and requires no credentials. The editable slides, speaker notes and review images are generated under build/. Change script.txt in place, keeping the chapter numbers and beat order used by render.py and ledger.py.

## Narrated film

Only the voice command sends the script to MiniMax and may incur charges. Supply MINIMAX_API_KEY via a secret manager or environment variable for that command only. MINIMAX_REGION defaults to cn. Use global for an international account. Keep the generated chapter audio and timestamps in build/work/mm/ for offline rebuilds. Move an affected chapter's cached files aside before synthesizing changed text.

```sh
python3 build.py voice
python3 build.py sync
python3 build.py video
```

Sync checks word timestamps against the script and writes the English transcript, subtitles and normalized mix. Video runs sync automatically and produces the film, audio, poster and nine clips with stills. To regenerate all outputs including slides and a ZIP in one pass after voice synthesis, use `python3 build.py package` instead of sync and video. Review build/work/review.jpg and the slide previews before sharing. If narration changes, update GUIDE.md chapter times and refresh timing.json from build/work/timing.json after sync.

Compute for this work was provided on Deucalion (CNCA/FCCN) under project 2026.00071.INOVIA.VERTICECRIATIVO, awarded by FCT through the BSC AI Factory.
