package controlplane

import (
	"path"
	"strings"
)

// producedMediaTypes is the fixed table of the media types the platform
// records for a produced file, by the extension of its name (ADR 025 §5).
// The agent never chooses a type.
var producedMediaTypes = map[string]string{
	"txt": "text/plain", "log": "text/plain", "md": "text/markdown", "csv": "text/csv", "tsv": "text/tab-separated-values",
	"json": "application/json", "ndjson": "application/x-ndjson", "yaml": "application/yaml", "yml": "application/yaml",
	"xml": "application/xml", "html": "text/html", "htm": "text/html", "xhtml": "application/xhtml+xml", "css": "text/css",
	"js": "text/javascript", "mjs": "text/javascript", "ics": "text/calendar", "vcf": "text/vcard", "tex": "application/x-tex",
	"pdf": "application/pdf", "rtf": "application/rtf", "epub": "application/epub+zip",
	"doc": "application/msword", "xls": "application/vnd.ms-excel", "ppt": "application/vnd.ms-powerpoint",
	"docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	"xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	"pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	"odt":  "application/vnd.oasis.opendocument.text", "ods": "application/vnd.oasis.opendocument.spreadsheet",
	"odp": "application/vnd.oasis.opendocument.presentation", "odg": "application/vnd.oasis.opendocument.graphics",
	"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp",
	"svg": "image/svg+xml", "bmp": "image/bmp", "tif": "image/tiff", "tiff": "image/tiff", "ico": "image/vnd.microsoft.icon",
	"mp3": "audio/mpeg", "wav": "audio/wav", "ogg": "audio/ogg", "oga": "audio/ogg", "flac": "audio/flac", "m4a": "audio/mp4",
	"mp4": "video/mp4", "m4v": "video/mp4", "webm": "video/webm", "mov": "video/quicktime", "mkv": "video/x-matroska",
	"avi": "video/x-msvideo", "zip": "application/zip", "tar": "application/x-tar", "gz": "application/gzip",
	"tgz": "application/gzip", "bz2": "application/x-bzip2", "xz": "application/x-xz", "7z": "application/x-7z-compressed",
	"sqlite": "application/vnd.sqlite3", "parquet": "application/vnd.apache.parquet",
}

// activeMediaTypes are those a browser could run or render as a page: they
// are served as application/octet-stream (ADR 025 §7).
var activeMediaTypes = map[string]bool{
	"text/html": true, "application/xhtml+xml": true, "image/svg+xml": true, "application/xml": true, "text/xml": true,
	"text/javascript": true, "application/javascript": true, "text/css": true,
}

// ProducedMediaType is the media type recorded for a produced file named
// name: from its extension, case ignored, or application/octet-stream.
func ProducedMediaType(name string) string {
	if t, ok := producedMediaTypes[strings.ToLower(strings.TrimPrefix(path.Ext(name), "."))]; ok {
		return t
	}
	return "application/octet-stream"
}

// ServedMediaType is the Content-Type a download of a produced file carries:
// its recorded type, unless the type is active content.
func ServedMediaType(recorded string) string {
	if activeMediaTypes[recorded] {
		return "application/octet-stream"
	}
	return recorded
}
