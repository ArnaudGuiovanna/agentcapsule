#!/bin/sh
# Run every document, image and video tool once, as in the guest: an
# unprivileged user, an empty home and temporary directory, no network. The
# test makes its own inputs and must leave nothing outside its directory.
set -eu
step=setup
trap 'status=$?; [ "$status" -eq 0 ] || echo "tools test failed: $step" >&2' EXIT
work=$(mktemp -d)
export HOME="$work/home" TMPDIR="$work/tmp" LANG=C.UTF-8
unset DISPLAY XDG_CONFIG_HOME XDG_CACHE_HOME MPLCONFIGDIR MPLBACKEND
mkdir "$HOME" "$TMPDIR"
cd "$HOME"
shared=$(ls -A /var/tmp)

step="Python libraries"
python3 - <<'PYTHON'
import importlib.util, sys
import docx, lxml, matplotlib, openpyxl, pandas, PIL, pptx, pypdf, reportlab, xlsxwriter
# Byte code on the read-only disk skips the source time check.
for module in (docx, matplotlib, openpyxl, pandas, pptx, pypdf, reportlab, xlsxwriter, importlib):
    with open(importlib.util.cache_from_source(module.__file__), "rb") as pyc:
        assert int.from_bytes(pyc.read(8)[4:], "little") == 1, module.__name__
import matplotlib.pyplot as plt
assert matplotlib.get_backend().lower() == "agg", matplotlib.get_backend()
from docx import Document
from pptx import Presentation
from PIL import Image, ImageDraw
from reportlab.pdfgen import canvas

document = Document()
document.add_heading("Quarterly tools report", 0)
document.add_paragraph("Written by python-docx.")
document.save("report.docx")
deck = Presentation()
slide = deck.slides.add_slide(deck.slide_layouts[0])
slide.shapes.title.text = "Tools slide"
deck.save("deck.pptx")
pandas.DataFrame({"tool": ["pandas"], "rows": [42]}).to_excel("table.xlsx", index=False)
figure, axis = plt.subplots(figsize=(4, 3))
axis.plot([1, 2, 3], [3, 1, 2])
axis.set_title("Chart")
figure.savefig("chart.png", dpi=80)
pdf = canvas.Canvas("reportlab.pdf")
pdf.drawString(72, 720, "Made by reportlab")
pdf.save()
assert "Made by reportlab" in pypdf.PdfReader("reportlab.pdf").pages[0].extract_text()
for i in range(10):
    frame = Image.new("RGB", (64, 64), (25 * i, 80, 160))
    ImageDraw.Draw(frame).rectangle((i * 4, 20, i * 4 + 16, 36), fill="white")
    frame.save(f"frame{i:02d}.png")
PYTHON

step="LibreOffice and Poppler"
# Writer, Impress and Calc each convert one document to PDF.
soffice --headless --convert-to pdf --outdir pdf report.docx deck.pptx table.xlsx >/dev/null
pdftotext pdf/report.pdf - | grep -q "Quarterly tools report"
pdftotext pdf/deck.pdf - | grep -q "Tools slide"
pdftotext pdf/table.pdf - | grep -q "pandas"
pdfinfo pdf/report.pdf | grep -q "^Pages: *1$"
pdftoppm -png -r 30 -f 1 -l 1 pdf/report.pdf page
test -s page-1.png

step=pandoc
printf '# Notes\n\nPandoc *converts* this.\n' > notes.md
pandoc notes.md -o notes.docx
python3 -c 'import docx, sys; assert "Pandoc converts this." in [p.text for p in docx.Document(sys.argv[1]).paragraphs]' notes.docx

step=FFmpeg
# A 1 s video from the generated frames, with a caption and a tone.
ffmpeg -nostdin -loglevel error -framerate 10 -i frame%02d.png -f lavfi -i sine=frequency=440:duration=1 \
  -vf "drawtext=text=Pi:font='DejaVu Sans':fontsize=12:x=4:y=4" -c:v libx264 -pix_fmt yuv420p -c:a aac -shortest \
  -movflags +faststart clip.mp4
ffmpeg -nostdin -loglevel error -framerate 10 -i frame%02d.png -c:v libvpx-vp9 -deadline realtime clip.webm
ffmpeg -nostdin -loglevel error -framerate 10 -i frame%02d.png clip.gif
ffmpeg -nostdin -loglevel error -f lavfi -i sine=duration=1 -c:a libmp3lame tone.mp3
ffprobe -v error -show_entries format=duration -of csv=p=0 clip.mp4 | grep -q "^1\."
test "$(ffprobe -v error -select_streams v:0 -show_entries stream=codec_name -of csv=p=0 clip.webm)" = vp9
test "$(ffprobe -v error -show_entries stream=codec_name -of csv=p=0 clip.gif)" = gif
test "$(ffprobe -v error -show_entries stream=codec_name -of csv=p=0 tone.mp3)" = mp3

step=ImageMagick
magick chart.png -resize 50% chart.jpg
test "$(magick identify -format %m chart.jpg)" = JPEG

step=fonts
for family in "DejaVu Sans" "Liberation Serif" Carlito Caladea "Noto Sans" "Noto Sans Symbols2" "Noto Color Emoji"; do
  test -n "$(fc-list "$family" family)"
done
# The fonts' cache from the image is valid: fontconfig wrote no user cache.
test -z "$(ls -A "$HOME/.cache/fontconfig" 2>/dev/null)"
step="files outside the test directory"
test "$(ls -A /var/tmp)" = "$shared"
cd /
rm -rf "$work"
echo "tools test passed"
