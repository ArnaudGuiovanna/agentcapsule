#!/bin/sh
# Called in the ffmpeg stage of the Dockerfile, an isolated Ubuntu build.
# FFmpeg for Pi: local files in; audio, images and short videos out. No network
# protocol, no capture device except the lavfi generators, no hardware probing.
set -eu
sha256sum -c - <<'SUMS'
1a4d394ae63d190a526cd052eb4415c156b5c5e2df37efab41a7de0b8fde2433  ffmpeg-9.1.tar.xz
8c0bf6017492434e11766c6cc841b30e4a6b31e896eaf813de0acd05757fd50e  ffmpeg-9.1.tar.xz.asc
397b3becedcd5a98769967ff1ff8501ddc89f8368b8f766e4701377d7dbaabe5  ffmpeg-devel.asc
SUMS
gpg --batch --no-options --dearmor --output ffmpeg-release.gpg ffmpeg-devel.asc
gpgv --keyring "$PWD/ffmpeg-release.gpg" ffmpeg-9.1.tar.xz.asc ffmpeg-9.1.tar.xz
tar --no-same-owner -xf ffmpeg-9.1.tar.xz
cd ffmpeg-9.1
# x264 makes the build GPL-2.0-or-later. The package ships its source below.
./configure --prefix=/usr --disable-debug --disable-doc --disable-network \
    --disable-autodetect --disable-ffplay --disable-indevs --enable-indev=lavfi --disable-outdevs \
    --enable-gpl --enable-libx264 --enable-libvpx --enable-libmp3lame --enable-libopus --enable-libdav1d \
    --enable-libfreetype --enable-libharfbuzz --enable-libfontconfig --enable-zlib --enable-lzma --enable-bzlib
make -j"$(nproc)" ffmpeg ffprobe
package=/build/package
doc="$package/usr/share/doc/ffmpeg"
install -d "$package/DEBIAN" "$package/usr/bin" "$doc"
install -m 0755 ffmpeg ffprobe "$package/usr/bin/"
install -m 0644 COPYING.GPLv2 "$doc/copyright"
install -m 0644 ../ffmpeg-9.1.tar.xz ../ffmpeg-9.1.tar.xz.asc ../build-ffmpeg.sh "$doc/"
./ffmpeg -hide_banner -buildconf > "$doc/build-options.txt" 2>&1
cat > "$package/DEBIAN/control" <<'CONTROL'
Package: ffmpeg
Version: 7:9.1-0agentcapsulepi1
Architecture: amd64
Maintainer: AgentCapsule contributors
Homepage: https://ffmpeg.org/
Depends: libc6, libx264-165, libvpx12, libmp3lame0, libopus0, libdav1d7, libfreetype6, libharfbuzz0b, libfontconfig1, zlib1g, liblzma5, libbz2-1.0
Description: FFmpeg upstream 9.1 for Pi in AgentCapsule.
 Local files only: no network protocols and no capture devices.
CONTROL
dpkg-deb --root-owner-group --build "$package" /build/ffmpeg.deb
