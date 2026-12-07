#!/usr/bin/env python3
"""Create an offline ODbL campus dataset from an OpenStreetMap API XML export.

Download URL and attribution are preserved in the output. No commercial tiles,
school map imagery or proprietary 3D assets are used.
"""
import argparse
import datetime
import hashlib
import json
import math
import re
import xml.etree.ElementTree as ET
from pathlib import Path

BBOX = "114.393,30.506,114.434,30.534"
URL = "https://api.openstreetmap.org/api/0.6/map?bbox=" + BBOX


def tags(element):
    return {tag.get("k"): tag.get("v") for tag in element.findall("tag")}


def stitch(parts):
    pending = [list(part) for part in parts if part]
    rings = []
    while pending:
        chain = pending.pop(0)
        while chain[0] != chain[-1]:
            for index, part in enumerate(pending):
                if chain[-1] == part[0]:
                    chain.extend(part[1:])
                elif chain[-1] == part[-1]:
                    chain.extend(list(reversed(part))[1:])
                elif chain[0] == part[-1]:
                    chain = part[:-1] + chain
                elif chain[0] == part[0]:
                    chain = list(reversed(part))[:-1] + chain
                else:
                    continue
                pending.pop(index)
                break
            else:
                break
        if len(chain) >= 4 and chain[0] == chain[-1]:
            rings.append(chain)
    return rings


def inside(point, ring):
    x, y = point
    hit = False
    for a, b in zip(ring, ring[1:] + ring[:1]):
        if (a[1] > y) != (b[1] > y) and x < (b[0] - a[0]) * (y - a[1]) / (b[1] - a[1]) + a[0]:
            hit = not hit
    return hit


def center(points):
    points = points[:-1] if points[0] == points[-1] else points
    return [sum(p[0] for p in points) / len(points), sum(p[1] for p in points) / len(points)]


def export(source, output):
    raw = source.read_bytes()
    # 防 XML 实体扩展（billion laughs）：OSM 数据不含 DTD/实体声明，出现即拒绝
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        raise SystemExit("输入 XML 含 DTD/ENTITY 声明，已拒绝解析")
    root = ET.fromstring(raw)
    nodes = {n.get("id"): (float(n.get("lon")), float(n.get("lat"))) for n in root.findall("node")}
    ways = {w.get("id"): w for w in root.findall("way")}
    refs = {key: [nd.get("ref") for nd in way.findall("nd")] for key, way in ways.items()}

    def geometry(ref):
        return [nodes[n] for n in refs.get(ref, []) if n in nodes]

    campus = next(r for r in root.findall("relation") if r.get("id") == "10717498")
    boundary_refs = [refs.get(m.get("ref"), []) for m in campus.findall("member") if m.get("role") == "outer"]
    boundary = [[nodes[n] for n in ring] for ring in stitch(boundary_refs)]
    if not boundary or any(not part for part in boundary_refs):
        raise ValueError("Incomplete HUST campus boundary")
    pitch = geometry("1023639994")  # OSM: 西操场足球场, open launch location.
    if not pitch:
        raise ValueError("Missing west football pitch")
    origin_lon, origin_lat = center(pitch)
    scale = 111320 * math.cos(math.radians(origin_lat))

    def project(points):
        return [[round((lon - origin_lon) * scale, 2), round(-(lat - origin_lat) * 111320, 2)] for lon, lat in points]

    def within(points):
        return any(inside(p, ring) for ring in boundary for p in [center(points), *points[::max(1, len(points) // 5)]])

    data = {"meta": {"name": "华中科技大学主校区", "origin": {"lat": origin_lat, "lon": origin_lon, "name": "西操场足球场"},
                     "source": URL, "campusRelation": "https://www.openstreetmap.org/relation/10717498",
                     "attribution": "© OpenStreetMap contributors", "license": "ODbL-1.0",
                     "licenseUrl": "https://opendatacommons.org/licenses/odbl/1-0/",
                     "sourceSha256": hashlib.sha256(raw).hexdigest(),
                     "exportedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                     "notes": "真实平面轮廓；未标注楼高采用估算；树木和地形为展示示意；无碰撞物理。仿真 NED 原点映射到西操场。"},
            "boundary": [project(ring) for ring in boundary], "buildings": [], "roads": [], "areas": [], "trees": [], "labels": []}
    relation_members = set()
    features = []
    for r in root.findall("relation"):
        t = tags(r)
        if not (t.get("building") or t.get("leisure") or t.get("natural") == "water"):
            continue
        outer = stitch([refs.get(m.get("ref"), []) for m in r.findall("member") if m.get("role") == "outer"])
        inner = stitch([refs.get(m.get("ref"), []) for m in r.findall("member") if m.get("role") == "inner"])
        for ring in outer:
            if any(n not in nodes for n in ring):
                continue
            pts = [nodes[n] for n in ring]
            holes = [[nodes[n] for n in hole] for hole in inner if all(n in nodes for n in hole) and inside(nodes[hole[0]], pts)]
            features.append(("relation/" + r.get("id"), t, pts, holes))
        relation_members.update(m.get("ref") for m in r.findall("member") if m.get("type") == "way" and outer)
    for key, way in ways.items():
        if key in relation_members:
            continue
        pts = geometry(key)
        if len(pts) >= 2 and len(pts) == len(refs[key]):
            features.append(("way/" + key, tags(way), pts, []))
    widths = {"primary": 15, "secondary": 12, "tertiary": 9, "residential": 7, "unclassified": 7, "service": 5,
              "pedestrian": 5, "footway": 2.4, "path": 2, "steps": 2, "cycleway": 3, "living_street": 5}
    for ident, t, points, holes in features:
        if not within(points):
            continue
        closed = points[0] == points[-1] and len(points) >= 4
        name = t.get("name", "")
        item = {"id": ident, "name": name, "p": project(points)}
        if holes:
            item["holes"] = [project(h) for h in holes]
        if t.get("building") and closed:
            levels = re.search(r"\d+(?:\.\d+)?", t.get("building:levels", ""))
            height = re.search(r"\d+(?:\.\d+)?", t.get("height", ""))
            item["h"] = round(float(height.group()) if height else float(levels.group()) * 3.2 if levels else 18, 1)
            item["h"] = min(100, max(3, item["h"]))
            item["heightSource"] = "height" if height else "levels" if levels else "estimated"
            item["type"] = t.get("building")
            data["buildings"].append(item)
        elif t.get("highway") and t.get("area") != "yes":
            if t.get("tunnel") != "yes":
                item["w"] = widths.get(t["highway"], 3)
                item["type"] = t["highway"]
                data["roads"].append(item)
        elif closed:
            kind = ("water" if t.get("natural") == "water" or t.get("water") else
                    "sport" if t.get("sport") or t.get("leisure") in ("pitch", "track", "sports_centre") else
                    "forest" if t.get("natural") in ("wood", "hill") or t.get("landuse") == "forest" else
                    "green" if t.get("leisure") in ("park", "garden") or t.get("landuse") in ("grass", "recreation_ground") else
                    "paving" if t.get("highway") and t.get("area") == "yes" else None)
            if kind:
                item["type"] = kind
                item["sport"] = t.get("sport", "")
                data["areas"].append(item)
        if name and any(k in name for k in ("图书馆", "青年园", "操场", "喻家山", "南大门", "梧桐")) and not t.get("highway"):
            x, z = project([center(points)])[0]
            data["labels"].append({"name": name, "x": x, "z": z, "h": item.get("h", 0)})
    for n in root.findall("node"):
        t = tags(n)
        coord = nodes[n.get("id")]
        if any(inside(coord, ring) for ring in boundary):
            if t.get("natural") == "tree":
                data["trees"].append(project([coord])[0])
            if t.get("natural") == "peak" or t.get("name") == "南大门":
                x, z = project([coord])[0]
                if not any(label["name"] == t.get("name") for label in data["labels"]):
                    data["labels"].append({"name": t.get("name", ""), "x": x, "z": z, "h": 0})
    label_groups = {}
    for label in data["labels"]:
        label_groups.setdefault(label["name"], []).append(label)
    data["labels"] = [{"name": name,
                       "x": round(sum(l["x"] for l in group) / len(group), 2),
                       "z": round(sum(l["z"] for l in group) / len(group), 2),
                       "h": max(l["h"] for l in group)} for name, group in label_groups.items()]
    all_points = [p for ring in data["boundary"] for p in ring]
    data["bounds"] = {"minX": min(p[0] for p in all_points), "maxX": max(p[0] for p in all_points),
                      "minZ": min(p[1] for p in all_points), "maxZ": max(p[1] for p in all_points)}
    output.write_text("// OSM-derived data, ODbL-1.0; attribution and source in meta.\nconst HUST_MAP=" + json.dumps(data, ensure_ascii=False, separators=(",", ":")) + ";\n", encoding="utf-8")
    print(json.dumps({"origin": data["meta"]["origin"], "bounds": data["bounds"], "counts": {k: len(data[k]) for k in ("buildings", "roads", "areas", "trees", "labels")}, "bytes": output.stat().st_size}, ensure_ascii=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    export(args.input, args.output)
