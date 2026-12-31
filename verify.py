"""Verify the Echoes discovery snapshot; optional --online checks canonical assets."""
from pathlib import Path
from urllib.parse import urlparse, unquote, urljoin
from urllib.request import Request, urlopen
import argparse
import hashlib
import json
import re
from collections import Counter

ROOT = Path(__file__).resolve().parent
BASE = "https://echoes.observer/"
SHA = lambda data: hashlib.sha256(data).hexdigest()

def require(condition, message):
    if not condition:
        raise ValueError(message)

def read(path):
    return json.loads((ROOT / path).read_bytes())

def resource_path(url):
    u = urlparse(url)
    require(u.scheme == "https" and u.netloc == "echoes.observer"
            and not u.query and not u.fragment, f"Noncanonical URL: {url}")
    path = unquote(u.path).lstrip("/")
    require(path and not any(p in ("", ".", "..") for p in path.split("/")),
            f"Invalid canonical path: {path}")
    return path

def references(value):
    if isinstance(value, dict):
        if "url" in value and "sha256" in value:
            yield value
        for x in value.values():
            yield from references(x)
    elif isinstance(value, list):
        for x in value:
            yield from references(x)

def verify_local():
    manifest = read("MANIFEST.json")
    records = manifest["files"]
    expected = {a["path"] for a in records}
    require(len(records) == len(expected), "Duplicate manifest paths")
    require(not expected.intersection({"MANIFEST.json", "SHA256SUMS.txt"}),
            "Recursive manifest entry")
    actual = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*")
              if p.is_file() and ".git" not in p.relative_to(ROOT).parts}
    require(actual == expected | {"MANIFEST.json", "SHA256SUMS.txt"},
            f"File inventory mismatch: {sorted(actual ^ (expected | {'MANIFEST.json', 'SHA256SUMS.txt'}))}")
    for a in records:
        data = (ROOT / a["path"]).read_bytes()
        require(len(data) == a["bytes"] and SHA(data) == a["sha256"],
                f"Manifest mismatch: {a['path']}")
    lines = (ROOT / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
    sums = dict((line.split("  ", 1)[1], line.split("  ", 1)[0]) for line in lines)
    require(len(lines) == len(sums) and set(sums) == expected | {"MANIFEST.json"},
            "Checksum inventory mismatch")
    for path, digest in sums.items():
        require(SHA((ROOT / path).read_bytes()) == digest, f"Checksum mismatch: {path}")
    idx = read("resource-index.json")
    require(idx["canonical"] == BASE and manifest["bookVersion"] == idx["publicationVersion"] == "V1.0.1",
            "Canonical identity or book version mismatch")
    require(idx["wholeResourceTrainingGrant"] is False and
            idx["restrictedMaterialsIncluded"] is False, "Invalid rights boundary")
    for path in idx["index"].values():
        require(path in expected, f"Missing index target: {path}")
    for url in idx["canonicalData"].values():
        resource_path(url)
    n, e, v = [read("graph/" + p + ".json") for p in ("nodes", "edges", "volumes")]
    ids = {x["id"] for x in n}
    require(len(n) == len(ids) == 379, "Node count/uniqueness")
    require(len(e) == len({x["edge"] for x in e}) == 1145, "Edge count/uniqueness")
    require(len(v) == len({x["id"] for x in v}) == 18, "Volume count/uniqueness")
    require(Counter(i for a in v for i in a["nodeIds"]) == Counter(ids),
            "Volume membership is not an exact partition")
    by_node = {x["id"]: x for x in n}
    by_volume = {x["id"]: x for x in v}
    for x in n:
        require(x["volumeId"] in by_volume and x["id"] in by_volume[x["volumeId"]]["nodeIds"],
                f"Invalid volume: {x['id']}")
        require(set(x) == {"id", "volumeId", "order", "title_zh", "title_en",
                           "cn_pages", "en_pages", "zh", "en"}, f"Unexpected node fields: {x['id']}")
        for lang, page_key, limit, prefix in (("zh", "cn_pages", 1708, "thought"),
                                               ("en", "en_pages", 2146, "thought-en")):
            lo, hi = x[page_key]
            require(1 <= lo <= hi <= limit, f"Page range: {x['id']} {lang}")
            require(resource_path(x[lang]["url"]) == f"{prefix}/nodes/{x['id']}.json",
                    f"Node URL: {x['id']} {lang}")
    for x in e:
        require(set(x) == {"edge", "source", "target", "ordinal", "relationType", "networkVersion",
                           "cnPage", "enPage", "sourceEnPage"}, f"Unexpected edge fields: {x['edge']}")
        require(x["source"] in ids and x["target"] in ids, f"Unknown endpoint: {x['edge']}")
        require(x["networkVersion"] == "2.1", f"Graph version: {x['edge']}")
        require(x["cnPage"] == by_node[x["target"]]["cn_pages"][0] and
                x["enPage"] == by_node[x["target"]]["en_pages"][0],
                f"Incorrect target page: {x['edge']}")
        lo, hi = by_node[x["source"]]["en_pages"]
        require(lo <= x["sourceEnPage"] <= hi, f"Incorrect source page: {x['edge']}")
    pairs = [(x["source"], x["ordinal"]) for x in e]
    require(len(pairs) == len(set(pairs)), "Duplicate outgoing edge ordinal")
    rounds, works, coll, digital = [read("digital/" + p + ".json")
        for p in ("rounds", "book-works", "collection", "resource-links")]
    counts = {"volumes": len(v), "nodes": len(n), "edges": len(e), "rounds": len(rounds),
              "bilingualNodeLinks": 2 * len(n), "digitalResourceLinks": len(digital),
              "bookWorks": len(works), "collectionEntries": len(coll)}
    require(counts == idx["counts"] == {"volumes":18, "nodes":379, "edges":1145, "rounds":24,
            "bilingualNodeLinks":758, "digitalResourceLinks":789, "bookWorks":10, "collectionEntries":33},
            "Resource counts mismatch")
    require(len({x["path"] for x in digital}) == 789, "Duplicate creative asset path")
    for x in digital:
        require(resource_path(x["url"]) == x["path"], f"Digital URL: {x['path']}")
    refs = list(references([n, rounds, works, digital]))
    require(len(refs) == 1639, "Incorrect indexed reference count")
    for x in refs:
        resource_path(x["url"])
        require(x["wholeResourceTrainingGrant"] is False and
                bool(re.fullmatch(r"[0-9a-f]{64}", x["sha256"])) and
                isinstance(x["bytes"], int) and x["bytes"] >= 0,
                f"Rights or checksum field: {x['url']}")
    books = read("books/editions.json")
    require([(x["language"], x["isbn"], x["pageCount"]) for x in books] ==
            [("zh-Hans", "978-981-94-9275-6", 1708), ("en", "978-981-94-9276-3", 2146)],
            "Edition identity mismatch")
    print(f"PASS local: {len(actual)} files; 18 volumes, 379 nodes, 1145 edges; 24 rounds; 1639 resource references.")
    return idx, refs, books, n, digital

def fetch(url):
    resource_path(url)
    req = Request(url, headers={"User-Agent": "Echoes-Archive-Verify/1.0",
                                "Accept-Encoding": "identity", "Cache-Control": "no-cache"})
    with urlopen(req, timeout=60) as response:
        require(response.status == 200 and response.geturl() == url,
                f"HTTP status or unexpected redirect: {url}")
        return response.read()

def verify_online(result, retrieve=fetch):
    idx, refs, books, nodes, digital = result
    raw = retrieve(BASE + "licence/public-resources.json")
    require(SHA(raw) == idx["sourcePublicManifestSHA256"],
            "Live resource manifest differs from this snapshot; stop publication and investigate (a legitimate newer site revision may require a new snapshot).")
    live = json.loads(raw)
    m = {x["path"]:x for x in live["files"]}
    require(len(m) == live["fileCount"] == 2497, "Live resource inventory mismatch")
    def verified_get(url):
        a = m[resource_path(url)]
        data = retrieve(url)
        require(len(data) == a["bytes"] and SHA(data) == a["sha256"],
                f"Live resource bytes mismatch: {url}")
        return data
    pub = json.loads(verified_get(BASE + "publication.json"))
    require(pub["status"] == "published" and pub["licenceActive"] is True and
            pub["counts"] == {"volumes":18,"nodes":379,"portals":1145,"rounds":24},
            "Live publication status/counts")
    for x in refs:
        a = m[resource_path(x["url"])]
        require(a["authorApproved"] is True and a["publicAccess"] is True and
                a["bytes"] == x["bytes"] and a["sha256"] == x["sha256"] and
                a["scopeClass"] == x["rightsClass"] and a["allowedActions"] == x["allowedActions"] and
                a["wholeResourceTrainingGrant"] is False, f"Live resource mismatch: {x['url']}")
    # Check the actual book bytes, not merely manifest claims.
    for book in books:
        p = next(x for x in pub["editions"] if x["language"] == book["language"])
        require(all(p[k] == book[k] for k in ("isbn", "pageCount", "version", "bytes", "sha256")),
                f"Live publication mismatch: {book['language']}")
        u = book["officialPdfManifest"]
        info = json.loads(verified_get(u))
        require(info["bytes"] == book["bytes"] and info["sha256"] == book["sha256"] and
                info["isbn"] == book["isbn"], f"Live PDF manifest mismatch: {u}")
        total = 0
        h = hashlib.sha256()
        for part in info["parts"]:
            require(bool(re.fullmatch(r"edition-[0-9]+\.bin", part)), "Unexpected PDF part")
            piece = verified_get(urljoin(u, part))
            total += len(piece)
            h.update(piece)
        require(total == book["bytes"] and h.hexdigest() == book["sha256"],
                f"Live PDF reconstructed bytes mismatch: {book['language']}")
        print(f"PASS live PDF: {book['language']} ({total} bytes)")
    # Read 15 actual resources (12 bilingual node JSONs and 3 digital resources).
    sample_nodes = [nodes[i] for i in (0, 75, 150, 225, 300, 378)]
    sample = [x[lang] for x in sample_nodes for lang in ("zh", "en")]
    sample += [digital[i] for i in (0, len(digital)//2, len(digital)-1)]
    for x in sample:
        d = verified_get(x["url"])
        require(len(d) == x["bytes"] and SHA(d) == x["sha256"], f"Live sampled file mismatch: {x['url']}")
    print("PASS online: exact public manifest, 1639 reference records, both reconstructed PDFs, 15 sampled resources.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--online", action="store_true", help="Verify official live snapshot; downloads both PDFs in memory (~43 MB).")
    args = parser.parse_args()
    try:
        result = verify_local()
        if args.online:
            verify_online(result)
    except Exception as e:
        raise SystemExit(f"FAIL: {e}")
