"""Well-known C/C++ libraries: upstream repo + tag scheme (for OSV commit queries), NVD CPE,
public headers (for #include reachability), version markers in headers and in compiled binaries."""
from __future__ import annotations

import re

# tags: format strings; {v} = 1.2.3, {u} = 1_2_3, {d} = 1-2-3
KNOWN = {
    "zlib": dict(names=["zlib", "libz", "zlib1", "zlibwapi"], repo="https://github.com/madler/zlib", tags=["v{v}"],
                 cpe=("zlib", "zlib"), headers=["zlib.h", "zconf.h"], license="Zlib",
                 vheader=("zlib.h", [r'#define\s+ZLIB_VERSION\s+"([\d.]+)']),
                 banner=r"(?:de|in)flate (\d+\.\d+\.\d+(?:\.\d+)?) Copyright"),
    "openssl": dict(names=["openssl", "libssl", "libcrypto", "libeay32", "ssleay32"], repo="https://github.com/openssl/openssl",
                    tags=["openssl-{v}", "OpenSSL_{u}"], cpe=("openssl", "openssl"), headers=["openssl/"], license=None,
                    vheader=("opensslv.h", [r'OPENSSL_VERSION_STR\s+"([\d.]+)"', r'OPENSSL_VERSION_TEXT\s+"OpenSSL ([\d.]+[a-z]?)']),
                    banner=r"OpenSSL (\d+\.\d+\.\d+[a-z]?) +\d"),
    "curl": dict(names=["curl", "libcurl", "libcurl-x64", "libcurl-d"], repo="https://github.com/curl/curl", tags=["curl-{u}"],
                 cpe=("haxx", "libcurl"), headers=["curl/"], license="curl",
                 vheader=("curlver.h", [r'LIBCURL_VERSION\s+"([\d.]+)']), banner=r"libcurl/(\d+\.\d+\.\d+)"),
    "sqlite": dict(names=["sqlite", "sqlite3", "libsqlite3"], repo="https://github.com/sqlite/sqlite", tags=["version-{v}"],
                   cpe=("sqlite", "sqlite"), headers=["sqlite3.h"], license="blessing",
                   vheader=("sqlite3.h", [r'#define\s+SQLITE_VERSION\s+"([\d.]+)"']), banner=None),
    "libpng": dict(names=["libpng", "png", "libpng16", "libpng16-16"], repo="https://github.com/pnggroup/libpng", tags=["v{v}"],
                   cpe=("libpng", "libpng"), headers=["png.h", "pngconf.h"], license="Libpng",
                   vheader=("png.h", [r'PNG_LIBPNG_VER_STRING\s+"([\d.]+)"']), banner=r"libpng version (\d+\.\d+\.\d+)"),
    "libxml2": dict(names=["libxml2", "libxml", "xml2", "libxml2-2"], repo="https://gitlab.gnome.org/GNOME/libxml2", tags=["v{v}"],
                    cpe=("xmlsoft", "libxml2"), headers=["libxml/"], license="MIT",
                    vheader=("xmlversion.h", [r'LIBXML_DOTTED_VERSION\s+"([\d.]+)"']), banner=None),
    "expat": dict(names=["expat", "libexpat", "libexpat-1"], repo="https://github.com/libexpat/libexpat", tags=["R_{u}"],
                  cpe=("libexpat_project", "libexpat"), headers=["expat.h", "expat_external.h"], license="MIT",
                  vheader=("expat.h", ["XML_MAJOR_VERSION", "XML_MINOR_VERSION", "XML_MICRO_VERSION"]), banner=r"expat_(\d+\.\d+\.\d+)"),
    "libjpeg-turbo": dict(names=["libjpeg-turbo", "jpeg", "libjpeg", "turbojpeg", "jpeg62", "libjpeg-62"],
                          repo="https://github.com/libjpeg-turbo/libjpeg-turbo", tags=["{v}"],
                          cpe=("libjpeg-turbo", "libjpeg-turbo"), headers=["jpeglib.h", "turbojpeg.h", "jconfig.h"],
                          license="IJG AND BSD-3-Clause AND Zlib",
                          vheader=("jconfig.h", [r'LIBJPEG_TURBO_VERSION\s+"?([\d.]+)']), banner=r"libjpeg-turbo version (\d+\.\d+\.\d+)"),
    "zstd": dict(names=["zstd", "libzstd"], repo="https://github.com/facebook/zstd", tags=["v{v}"], cpe=("facebook", "zstandard"),
                 headers=["zstd.h", "zdict.h"], license="BSD-3-Clause OR GPL-2.0-only",
                 vheader=("zstd.h", ["ZSTD_VERSION_MAJOR", "ZSTD_VERSION_MINOR", "ZSTD_VERSION_RELEASE"]), banner=None),
    "lz4": dict(names=["lz4", "liblz4"], repo="https://github.com/lz4/lz4", tags=["v{v}"], cpe=("lz4_project", "lz4"),
                headers=["lz4.h", "lz4hc.h", "lz4frame.h"], license="BSD-2-Clause",
                vheader=("lz4.h", ["LZ4_VERSION_MAJOR", "LZ4_VERSION_MINOR", "LZ4_VERSION_RELEASE"]), banner=None),
    "mbedtls": dict(names=["mbedtls", "mbed-tls", "libmbedtls", "mbedcrypto", "mbedx509"], repo="https://github.com/Mbed-TLS/mbedtls",
                    tags=["v{v}", "mbedtls-{v}"], cpe=("arm", "mbed_tls"), headers=["mbedtls/", "psa/"],
                    license="Apache-2.0 OR GPL-2.0-or-later",
                    vheader=("build_info.h", [r'MBEDTLS_VERSION_STRING\s+"([\d.]+)"']), banner=r"Mbed TLS (\d+\.\d+\.\d+)"),
    "libuv": dict(names=["libuv", "uv"], repo="https://github.com/libuv/libuv", tags=["v{v}"], cpe=("libuv", "libuv"),
                  headers=["uv.h", "uv/"], license="MIT",
                  vheader=("version.h", ["UV_VERSION_MAJOR", "UV_VERSION_MINOR", "UV_VERSION_PATCH"]), banner=None),
    "freetype": dict(names=["freetype", "freetype2", "libfreetype", "freetype6"], repo="https://gitlab.freedesktop.org/freetype/freetype",
                     tags=["VER-{d}"], cpe=("freetype", "freetype"), headers=["ft2build.h", "freetype/"],
                     license="FTL OR GPL-2.0-or-later",
                     vheader=("freetype.h", ["FREETYPE_MAJOR", "FREETYPE_MINOR", "FREETYPE_PATCH"]), banner=None),
    "pcre2": dict(names=["pcre2", "libpcre2", "pcre2-8"], repo="https://github.com/PCRE2Project/pcre2", tags=["pcre2-{v}"],
                  cpe=("pcre", "pcre2"), headers=["pcre2.h"], license="BSD-3-Clause",
                  vheader=("pcre2.h", ["PCRE2_MAJOR", "PCRE2_MINOR"]), banner=None),
    "libwebp": dict(names=["libwebp", "webp", "libwebpdecoder", "libsharpyuv"], repo="https://chromium.googlesource.com/webm/libwebp",
                    tags=["v{v}"], cpe=("webmproject", "libwebp"), headers=["webp/"], license="BSD-3-Clause", vheader=None, banner=None),
    "libtiff": dict(names=["libtiff", "tiff", "libtiff-6", "libtiff-5"], repo="https://gitlab.com/libtiff/libtiff", tags=["v{v}"],
                    cpe=("libtiff", "libtiff"), headers=["tiff.h", "tiffio.h"], license="libtiff",
                    vheader=("tiffvers.h", [r'TIFFLIB_VERSION_STR\s+"LIBTIFF, Version ([\d.]+)']), banner=r"LIBTIFF, Version (\d+\.\d+\.\d+)"),
    "protobuf": dict(names=["protobuf", "libprotobuf", "libprotobuf-lite"], repo="https://github.com/protocolbuffers/protobuf",
                     tags=["v{v}"], cpe=("google", "protobuf"), headers=["google/protobuf/"], license="BSD-3-Clause",
                     vheader=None, banner=None),
    "boost": dict(names=["boost"], repo="https://github.com/boostorg/boost", tags=["boost-{v}"], cpe=("boost", "boost"),
                  headers=["boost/"], license="BSL-1.0",
                  vheader=("version.hpp", [r'BOOST_LIB_VERSION\s+"([\d_]+)"']), banner=None),
    "libarchive": dict(names=["libarchive"], repo="https://github.com/libarchive/libarchive", tags=["v{v}"],
                       cpe=("libarchive", "libarchive"), headers=["archive.h", "archive_entry.h"], license="BSD-2-Clause",
                       vheader=("archive.h", [r'ARCHIVE_VERSION_ONLY_STRING\s+"([\d.]+)']), banner=r"libarchive (\d+\.\d+\.\d+)"),
    "xz": dict(names=["xz", "liblzma", "lzma"], repo="https://github.com/tukaani-project/xz", tags=["v{v}"], cpe=("tukaani", "xz"),
               headers=["lzma.h", "lzma/"], license=None,
               vheader=("version.h", ["LZMA_VERSION_MAJOR", "LZMA_VERSION_MINOR", "LZMA_VERSION_PATCH"]), banner=None),
    "bzip2": dict(names=["bzip2", "libbz2", "bz2"], repo="https://gitlab.com/bzip2/bzip2", tags=["bzip2-{v}"], cpe=("bzip", "bzip2"),
                  headers=["bzlib.h"], license="bzip2-1.0.6", vheader=None, banner=r"bzip2/libbzip2 v?(\d+\.\d+\.\d+)"),
    "libssh2": dict(names=["libssh2", "ssh2"], repo="https://github.com/libssh2/libssh2", tags=["libssh2-{v}"],
                    cpe=("libssh2", "libssh2"), headers=["libssh2.h"], license="BSD-3-Clause",
                    vheader=("libssh2.h", [r'LIBSSH2_VERSION\s+"([\d.]+)"']), banner=None),
    "nghttp2": dict(names=["nghttp2", "libnghttp2"], repo="https://github.com/nghttp2/nghttp2", tags=["v{v}"],
                    cpe=("nghttp2", "nghttp2"), headers=["nghttp2/"], license="MIT",
                    vheader=("nghttp2ver.h", [r'NGHTTP2_VERSION\s+"([\d.]+)"']), banner=None),
    "c-ares": dict(names=["c-ares", "cares", "libcares"], repo="https://github.com/c-ares/c-ares", tags=["v{v}", "cares-{u}"],
                   cpe=("c-ares_project", "c-ares"), headers=["ares.h"], license="MIT",
                   vheader=("ares_version.h", [r'ARES_VERSION_STR\s+"([\d.]+)"']), banner=None),
    "libevent": dict(names=["libevent", "libevent_core"], repo="https://github.com/libevent/libevent",
                     tags=["release-{v}-stable"], cpe=("libevent_project", "libevent"), headers=["event2/", "event.h"],
                     license="BSD-3-Clause", vheader=None, banner=None),
    "nlohmann-json": dict(names=["nlohmann_json", "nlohmann-json"], repo="https://github.com/nlohmann/json", tags=["v{v}"],
                          cpe=("json-for-modern-cpp_project", "json-for-modern-cpp"), headers=["nlohmann/"], license="MIT",
                          vheader=None, banner=None),
    "lua": dict(names=["lua", "liblua", "lua51", "lua53", "lua54", "lua5.1", "lua5.3", "lua5.4"], repo="https://github.com/lua/lua",
                tags=["v{v}", "v{d}"], cpe=("lua", "lua"), headers=["lua.h", "lauxlib.h", "lualib.h"], license="MIT",
                vheader=("lua.h", [r'LUA_RELEASE\s+"Lua ([\d.]+)"', r'LUA_VERSION_RELEASE\s+"([\d.]+)"']),
                banner=r"Lua (5\.\d+\.\d+)  Copyright"),
    "fmt": dict(names=["fmt"], repo="https://github.com/fmtlib/fmt", tags=["{v}"], cpe=("fmt", "fmt"), headers=["fmt/"],
                license="MIT", vheader=None, banner=None),
    "spdlog": dict(names=["spdlog"], repo="https://github.com/gabime/spdlog", tags=["v{v}"], cpe=("gabime", "spdlog"),
                   headers=["spdlog/"], license="MIT", vheader=None, banner=None),
}

_BY_NAME = {}
for key, info in KNOWN.items():
    for n in info["names"] + [key]:
        _BY_NAME[n.lower()] = key
_BY_REPO = {re.sub(r"^https?://", "", info["repo"]).lower(): key for key, info in KNOWN.items()}


def lookup_name(name: str) -> str | None:
    """Map a package / library file name to a known library key."""
    n = name.lower()
    n = re.sub(r"\.(dll|so|dylib|lib|a)$", "", n)
    n = re.sub(r"\.so(\.\d+)*$", "", n)
    for cand in (n, re.sub(r"[-_.]?(x64|x86|arm64|d|md|mt|static|shared)$", "", n),
                 re.sub(r"[-_]?\d+([-_.]\d+)*([-_.](x64|x86|arm64))?$", "", n)):
        if cand in _BY_NAME:
            return _BY_NAME[cand]
    return None


def lookup_repo(url: str) -> str | None:
    u = re.sub(r"^https?://", "", url.lower()).removesuffix(".git").rstrip("/")
    return _BY_REPO.get(u)


def license_for(key: str, version: str | None) -> str | None:
    if key == "openssl" and version:
        return "Apache-2.0" if re.match(r"^[3-9]\.", version) else "OpenSSL"
    return KNOWN[key].get("license")


def tag_candidates(key: str, version: str) -> list[str]:
    return [t.format(v=version, u=version.replace(".", "_"), d=version.replace(".", "-")) for t in KNOWN[key]["tags"]]


def headers_for(key: str) -> list[str]:
    return list(KNOWN[key]["headers"])


def version_from_header(key: str, text: str) -> str | None:
    vh = KNOWN[key].get("vheader")
    if not vh:
        return None
    _fname, pats = vh
    if pats and all(re.fullmatch(r"[A-Z0-9_]+", p) for p in pats):  # numeric #define components
        parts = []
        for p in pats:
            m = re.search(rf"#define\s+{p}\s+(\d+)", text)
            if not m:
                return None
            parts.append(m.group(1))
        return ".".join(parts)
    for p in pats:
        m = re.search(p, text)
        if m:
            v = m.group(1)
            return v.replace("_", ".") if key == "boost" else v
    return None


def banner_scan(data: bytes) -> list[tuple[str, str]]:
    """Find (library key, version) markers embedded in a compiled binary."""
    found = []
    text = data.decode("latin-1", errors="ignore")
    for key, info in KNOWN.items():
        if info.get("banner"):
            m = re.search(info["banner"], text)
            if m:
                found.append((key, m.group(1)))
    return found
