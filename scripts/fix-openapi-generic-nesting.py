#!/usr/bin/env python3
"""Repair springdoc generic-nesting degradations in an OpenAPI 3 document.

Usage:
    python3 scripts/fix-openapi-generic-nesting.py <input.json> <output.json>

Background: springdoc-openapi can degrade $refs when generics are nested
(ApiResponse<Pagination<CustomerVO>>), emitting {"type":"object","title":"X"}
shells with no properties and arrays with no items. restish then renders them
as "(object)" / "[<any>]", hiding every field. This script restores them by
pointing shells back at the real component schema and borrowing array items
from the concrete VO definition. Original file is never modified.

Two patterns are repaired:
  1. object shells: {"type":"object","title":"X"} with no properties, where X
     exists in components.schemas  -> replaced by {"$ref": "#/components/schemas/X"}
  2. arrays with no items, where a sibling definition of the same property name
     exists on the concrete VO -> items copied from there
"""
import copy
import json
import re
import sys

SRC = sys.argv[1]
DST = sys.argv[2]

doc = json.load(open(SRC, encoding="utf-8"))
S = doc.get("components", {}).get("schemas", {})
REAL = set(S)

# schema 名形如 ApiResponse«Pagination«CustomerVO»» / Pagination«CustomerVO»
GEN_RE = re.compile(r"^(?:ApiResponse|Pagination)«(.+)»$")


def concrete_name(schema_name):
    """ApiResponse«Pagination«CustomerVO»» -> CustomerVO（逐层剥掉泛型外壳）"""
    n = schema_name
    while True:
        m = GEN_RE.match(n)
        if not m:
            return n
        n = m.group(1)


def fix(node, owner_concrete, prop_name=None):
    """递归修复一个 schema 子树。owner_concrete 是本体的 schema 名。"""
    if not isinstance(node, dict):
        return node

    # 1. object shell -> $ref
    if (
        node.get("type") == "object"
        and node.get("title") in REAL
        and not node.get("properties")
        and "$ref" not in node
    ):
        return {"$ref": f"#/components/schemas/{node['title']}"}

    # 2. array without items -> borrow by property name (global donor index)
    if node.get("type") == "array" and not node.get("items") and prop_name in DONORS:
        node = dict(node)
        node["items"] = copy.deepcopy(DONORS[prop_name])

    if "properties" in node and isinstance(node["properties"], dict):
        for k, v in node["properties"].items():
            node["properties"][k] = fix(v, owner_concrete, k)
    if "items" in node and isinstance(node["items"], dict):
        node["items"] = fix(node["items"], owner_concrete, prop_name)
    for key in ("allOf", "oneOf", "anyOf"):
        if isinstance(node.get(key), list):
            node[key] = [fix(x, owner_concrete, prop_name) for x in node[key]]
    return node


def collect_donors():
    """全局索引：属性名 -> 第一个带 items 的 array 定义"""
    donors = {}
    for _, body in S.items():
        for k, v in (body.get("properties") or {}).items():
            if isinstance(v, dict) and v.get("type") == "array" and v.get("items"):
                donors.setdefault(k, v["items"])
    return donors


DONORS = collect_donors()


def borrow_items(owner_concrete, node):
    """按属性名全局借 items；调用方在遍历属性时传入属性名，这里作为兜底"""
    return None


# 第二遍：按属性名从本体补 array items
def fix_properties_of_container(container, owner_concrete):
    if not isinstance(container, dict):
        return
    body = S.get(owner_concrete)
    if not body or not isinstance(body.get("properties"), dict):
        return
    for k, v in (container.get("properties") or {}).items():
        if isinstance(v, dict) and v.get("type") == "array" and not v.get("items"):
            donor = body["properties"].get(k)
            if isinstance(donor, dict) and donor.get("items"):
                v["items"] = copy.deepcopy(donor["items"])
        # list -> items -> object 内层再补
        if isinstance(v, dict):
            inner = v.get("items") if v.get("type") == "array" else v
            if isinstance(inner, dict):
                fix_properties_of_container(inner, owner_concrete)


stats = {"ref_object": 0, "array_items": 0}


def count(node):
    if not isinstance(node, dict):
        return 0, 0
    a = b = 0
    if node.get("type") == "object" and node.get("title") in REAL and not node.get("properties"):
        a += 1
    if node.get("type") == "array" and not node.get("items"):
        b += 1
    for v in (node.get("properties") or {}).values():
        x, y = count(v)
        a += x
        b += y
    if isinstance(node.get("items"), dict):
        x, y = count(node["items"])
        a += x
        b += y
    for key in ("allOf", "oneOf", "anyOf"):
        for v in node.get(key) or []:
            x, y = count(v)
            a += x
            b += y
    return a, b


before = {"object_shell": 0, "array_no_items": 0}
for name, node in S.items():
    a, b = count(node)
    before["object_shell"] += a
    before["array_no_items"] += b
print("修复前:", before)

for name, node in list(S.items()):
    concrete = concrete_name(name)
    S[name] = fix(node, concrete)

after = {"object_shell": 0, "array_no_items": 0}
for name, node in S.items():
    a, b = count(node)
    after["object_shell"] += a
    after["array_no_items"] += b
print("修复后:", after)

json.dump(doc, open(DST, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
print("written:", DST)
