"""Freemediabros Core — minimal JSON-Schema subset validator (no dependencies).

Supported keywords: type, properties, required, additionalProperties (bool),
items, enum, minimum, maximum, minLength, maxLength, pattern, maxItems.
"""

import re

_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "boolean": bool,
    "null": type(None),
}


def _is_type(value, name):
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, _TYPES[name])


def validate(value, schema, path="$"):
    errors = []
    expected = schema.get("type")
    if expected:
        names = expected if isinstance(expected, list) else [expected]
        if not any(_is_type(value, n) for n in names):
            return ["%s: expected %s" % (path, "/".join(names))]
    if "enum" in schema and value not in schema["enum"]:
        errors.append("%s: value not allowed" % path)
    if isinstance(value, str):
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append("%s: too long" % path)
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append("%s: too short" % path)
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append("%s: bad format" % path)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append("%s: below minimum" % path)
        if "maximum" in schema and value > schema["maximum"]:
            errors.append("%s: above maximum" % path)
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errors.append("%s: missing %s" % (path, key))
        props = schema.get("properties", {})
        for key, sub in props.items():
            if key in value:
                errors.extend(validate(value[key], sub, "%s.%s" % (path, key)))
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errors.append("%s: unexpected field %s" % (path, key))
        elif isinstance(schema.get("additionalProperties"), dict):
            for key, sub_value in value.items():
                if key not in props:
                    errors.extend(validate(sub_value, schema["additionalProperties"], "%s.%s" % (path, key)))
    if isinstance(value, list):
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append("%s: too many items" % path)
        if "items" in schema:
            for i, item in enumerate(value):
                errors.extend(validate(item, schema["items"], "%s[%d]" % (path, i)))
    return errors
