package external

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// validateToolInput enforces the advertised JSON Schema before a proposal is
// recorded and again before dispatch. Norma's validator intentionally ignores
// additionalProperties, enum and bounds, so it cannot be the broker's gate.
// Unsupported schema keywords fail closed rather than silently weakening a
// third-party tool's declared contract.
func validateToolInput(schema map[string]any, raw []byte) error {
	if len(raw) == 0 || len(raw) > 16<<10 || !utf8.Valid(raw) {
		return errors.New("invalid tool input")
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("trailing tool input")
	}
	if _, ok := value.(map[string]any); !ok {
		return errors.New("tool input must be an object")
	}
	return validateToolValue(schema, value, 0)
}

func supportedToolSchema(source map[string]any) error {
	schema, err := normalizeToolSchema(source)
	if err != nil {
		return err
	}
	if schema["type"] != "object" {
		return errors.New("tool schema root must be an object")
	}
	return validateToolSchemaNode(schema, 0)
}

func validateToolValue(source map[string]any, value any, depth int) error {
	if depth > 12 || source == nil {
		return errors.New("unsupported tool schema depth")
	}
	schema, err := normalizeToolSchema(source)
	if err != nil {
		return err
	}
	if err := validateToolSchemaNode(schema, depth); err != nil {
		return err
	}
	return validateNormalizedToolValue(schema, value, depth)
}

// Check every branch and property, including fields absent from this input.
// Otherwise an unsupported keyword could stay hidden until a later call.
func validateToolSchemaNode(schema map[string]any, depth int) error {
	if depth > 12 || schema == nil {
		return errors.New("unsupported tool schema depth")
	}
	for key, value := range schema {
		switch key {
		case "type":
			if !validToolType(value) {
				return errors.New("invalid tool schema type")
			}
		case "properties":
			props, ok := value.(map[string]any)
			if !ok {
				return errors.New("invalid tool schema properties")
			}
			for _, entry := range props {
				child, ok := entry.(map[string]any)
				if !ok {
					return errors.New("invalid tool schema property")
				}
				if err := validateToolSchemaNode(child, depth+1); err != nil {
					return err
				}
			}
		case "items", "additionalProperties":
			if flag, ok := value.(bool); ok && key == "additionalProperties" {
				_ = flag
				continue
			}
			child, ok := value.(map[string]any)
			if !ok {
				return errors.New("invalid tool schema nested value")
			}
			if err := validateToolSchemaNode(child, depth+1); err != nil {
				return err
			}
		case "allOf", "anyOf", "oneOf":
			entries, ok := value.([]any)
			if !ok || len(entries) == 0 || len(entries) > 16 {
				return errors.New("invalid tool schema branches")
			}
			for _, entry := range entries {
				child, ok := entry.(map[string]any)
				if !ok {
					return errors.New("invalid tool schema branch")
				}
				if err := validateToolSchemaNode(child, depth+1); err != nil {
					return err
				}
			}
		case "required", "enum", "examples":
			if _, ok := value.([]any); !ok {
				return errors.New("invalid tool schema list")
			}
		case "const", "default", "title", "description", "deprecated", "readOnly", "writeOnly":
			// Annotations and exact values are checked when relevant below.
		case "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf":
			n, ok := value.(json.Number)
			if !ok || len(n.String()) > 128 {
				return errors.New("invalid tool schema numeric bound")
			}
			if _, valid := new(big.Rat).SetString(n.String()); !valid {
				return errors.New("invalid tool schema numeric bound")
			}
		case "minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties":
			if _, _, err := toolBound(schema, key); err != nil {
				return err
			}
		case "pattern":
			pattern, ok := value.(string)
			if !ok || len(pattern) > 256 {
				return errors.New("invalid tool schema pattern")
			}
			if _, err := regexp.Compile(pattern); err != nil {
				return err
			}
		case "uniqueItems":
			if _, ok := value.(bool); !ok {
				return errors.New("invalid tool schema uniqueItems")
			}
		default:
			return fmt.Errorf("unsupported tool schema keyword %q", key)
		}
	}
	return nil
}

func validToolType(value any) bool {
	valid := func(name string) bool {
		switch name {
		case "object", "array", "string", "number", "integer", "boolean", "null":
			return true
		}
		return false
	}
	switch v := value.(type) {
	case string:
		return valid(v)
	case []any:
		if len(v) == 0 {
			return false
		}
		for _, item := range v {
			name, ok := item.(string)
			if !ok || !valid(name) {
				return false
			}
		}
		return true
	}
	return false
}

func normalizeToolSchema(source map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(source)
	if err != nil || len(raw) > 16<<10 {
		return nil, errors.New("invalid or oversized tool schema")
	}
	var normalized map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&normalized) != nil || normalized == nil {
		return nil, errors.New("invalid tool schema")
	}
	return normalized, nil
}

func validateNormalizedToolValue(schema map[string]any, value any, depth int) error {
	if depth > 12 {
		return errors.New("unsupported tool schema depth")
	}
	for key := range schema {
		switch key {
		case "type", "properties", "required", "additionalProperties", "items", "enum", "const",
			"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf",
			"minLength", "maxLength", "pattern", "minItems", "maxItems", "uniqueItems",
			"minProperties", "maxProperties", "allOf", "anyOf", "oneOf",
			"title", "description", "default", "examples", "deprecated", "readOnly", "writeOnly":
		default:
			return fmt.Errorf("unsupported tool schema keyword %q", key)
		}
	}
	if typ, present := schema["type"]; present {
		if !toolTypeMatches(typ, value) {
			return errors.New("tool input type does not match schema")
		}
	} else if depth == 0 {
		return errors.New("tool schema must declare object type")
	}
	if values, present := schema["enum"]; present {
		options, ok := values.([]any)
		if !ok || len(options) == 0 {
			return errors.New("invalid tool schema enum")
		}
		found := false
		for _, option := range options {
			if toolJSONEqual(option, value) {
				found = true
				break
			}
		}
		if !found {
			return errors.New("tool input outside schema enum")
		}
	}
	if constant, present := schema["const"]; present && !toolJSONEqual(constant, value) {
		return errors.New("tool input differs from schema const")
	}
	if err := validateToolCombinators(schema, value, depth); err != nil {
		return err
	}
	switch v := value.(type) {
	case map[string]any:
		return validateToolObject(schema, v, depth)
	case []any:
		return validateToolArray(schema, v, depth)
	case string:
		return validateToolString(schema, v)
	case json.Number:
		return validateToolNumber(schema, v)
	default:
		return nil
	}
}

func toolTypeMatches(declared any, value any) bool {
	match := func(name string) bool {
		switch name {
		case "object":
			_, ok := value.(map[string]any)
			return ok
		case "array":
			_, ok := value.([]any)
			return ok
		case "string":
			_, ok := value.(string)
			return ok
		case "number":
			_, ok := value.(json.Number)
			return ok
		case "integer":
			n, ok := value.(json.Number)
			if !ok || len(n.String()) > 128 {
				return false
			}
			exact, valid := new(big.Rat).SetString(n.String())
			return valid && exact.IsInt()
		case "boolean":
			_, ok := value.(bool)
			return ok
		case "null":
			return value == nil
		default:
			return false
		}
	}
	switch v := declared.(type) {
	case string:
		return match(v)
	case []any:
		if len(v) == 0 {
			return false
		}
		for _, entry := range v {
			name, ok := entry.(string)
			if !ok {
				return false
			}
			if match(name) {
				return true
			}
		}
	}
	return false
}

func toolJSONEqual(a, b any) bool {
	ra, ea := json.Marshal(a)
	rb, eb := json.Marshal(b)
	return ea == nil && eb == nil && bytes.Equal(ra, rb)
}

func validateToolCombinators(schema map[string]any, value any, depth int) error {
	for _, name := range []string{"allOf", "anyOf", "oneOf"} {
		valueSchemas, present := schema[name]
		if !present {
			continue
		}
		entries, ok := valueSchemas.([]any)
		if !ok || len(entries) == 0 || len(entries) > 16 {
			return errors.New("invalid tool schema combinator")
		}
		matches := 0
		for _, entry := range entries {
			child, ok := entry.(map[string]any)
			if !ok {
				return errors.New("invalid tool schema branch")
			}
			if validateNormalizedToolValue(child, value, depth+1) == nil {
				matches++
			}
		}
		if name == "allOf" && matches != len(entries) || name == "anyOf" && matches == 0 || name == "oneOf" && matches != 1 {
			return errors.New("tool input does not satisfy schema branch")
		}
	}
	return nil
}

func toolBound(schema map[string]any, key string) (int, bool, error) {
	value, present := schema[key]
	if !present {
		return 0, false, nil
	}
	n, ok := value.(json.Number)
	if !ok {
		return 0, true, errors.New("invalid tool schema bound")
	}
	i, err := strconv.Atoi(n.String())
	if err != nil || i < 0 {
		return 0, true, errors.New("invalid tool schema bound")
	}
	return i, true, nil
}

func validateToolObject(schema map[string]any, value map[string]any, depth int) error {
	if min, yes, err := toolBound(schema, "minProperties"); err != nil || yes && len(value) < min {
		return errors.New("tool object below schema minimum")
	}
	if max, yes, err := toolBound(schema, "maxProperties"); err != nil || yes && len(value) > max {
		return errors.New("tool object above schema maximum")
	}
	props := map[string]any{}
	if raw, present := schema["properties"]; present {
		var ok bool
		props, ok = raw.(map[string]any)
		if !ok {
			return errors.New("invalid tool schema properties")
		}
	}
	if raw, present := schema["required"]; present {
		required, ok := raw.([]any)
		if !ok {
			return errors.New("invalid tool schema required")
		}
		for _, item := range required {
			key, ok := item.(string)
			if !ok {
				return errors.New("invalid tool schema required")
			}
			if _, exists := value[key]; !exists {
				return fmt.Errorf("missing required tool field %q", key)
			}
		}
	}
	for key, item := range value {
		if entry, found := props[key]; found {
			child, ok := entry.(map[string]any)
			if !ok {
				return errors.New("invalid tool schema property")
			}
			if err := validateNormalizedToolValue(child, item, depth+1); err != nil {
				return err
			}
			continue
		}
		if extra, found := schema["additionalProperties"]; found {
			switch setting := extra.(type) {
			case bool:
				if setting {
					continue
				}
			case map[string]any:
				if err := validateNormalizedToolValue(setting, item, depth+1); err == nil {
					continue
				} else {
					return err
				}
			default:
				return errors.New("invalid tool schema additionalProperties")
			}
			return fmt.Errorf("unknown tool field %q", key)
		}
		// JSON Schema defaults to permitting additional properties. The broker
		// still requires an explicit allowlist for the tool name and approval
		// of the full argument object.
	}
	return nil
}

func validateToolArray(schema map[string]any, value []any, depth int) error {
	if min, yes, err := toolBound(schema, "minItems"); err != nil || yes && len(value) < min {
		return errors.New("tool array below schema minimum")
	}
	if max, yes, err := toolBound(schema, "maxItems"); err != nil || yes && len(value) > max {
		return errors.New("tool array above schema maximum")
	}
	if unique, present := schema["uniqueItems"]; present {
		flag, ok := unique.(bool)
		if !ok {
			return errors.New("invalid tool schema uniqueItems")
		}
		if flag {
			seen := map[string]bool{}
			for _, item := range value {
				raw, _ := json.Marshal(item)
				if seen[string(raw)] {
					return errors.New("duplicate tool array item")
				}
				seen[string(raw)] = true
			}
		}
	}
	if childValue, present := schema["items"]; present {
		child, ok := childValue.(map[string]any)
		if !ok {
			return errors.New("unsupported tool schema items")
		}
		for _, item := range value {
			if err := validateNormalizedToolValue(child, item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateToolString(schema map[string]any, value string) error {
	length := utf8.RuneCountInString(value)
	if min, yes, err := toolBound(schema, "minLength"); err != nil || yes && length < min {
		return errors.New("tool string below schema minimum")
	}
	if max, yes, err := toolBound(schema, "maxLength"); err != nil || yes && length > max {
		return errors.New("tool string above schema maximum")
	}
	if raw, present := schema["pattern"]; present {
		pattern, ok := raw.(string)
		if !ok || len(pattern) > 256 {
			return errors.New("invalid tool schema pattern")
		}
		re, err := regexp.Compile(pattern)
		if err != nil || !re.MatchString(value) {
			return errors.New("tool string does not match schema pattern")
		}
	}
	return nil
}

func validateToolNumber(schema map[string]any, value json.Number) error {
	if len(value.String()) > 128 {
		return errors.New("tool number exceeds precision limit")
	}
	n, ok := new(big.Rat).SetString(value.String())
	if !ok {
		return errors.New("invalid tool number")
	}
	for _, key := range []string{"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf"} {
		bound, present := schema[key]
		if !present {
			continue
		}
		valueBound, ok := bound.(json.Number)
		if !ok {
			return errors.New("invalid tool schema numeric bound")
		}
		b, valid := new(big.Rat).SetString(valueBound.String())
		if !valid {
			return errors.New("invalid tool schema numeric bound")
		}
		switch key {
		case "minimum":
			if n.Cmp(b) < 0 {
				return errors.New("tool number below schema minimum")
			}
		case "maximum":
			if n.Cmp(b) > 0 {
				return errors.New("tool number above schema maximum")
			}
		case "exclusiveMinimum":
			if n.Cmp(b) <= 0 {
				return errors.New("tool number below schema exclusive minimum")
			}
		case "exclusiveMaximum":
			if n.Cmp(b) >= 0 {
				return errors.New("tool number above schema exclusive maximum")
			}
		case "multipleOf":
			if b.Sign() <= 0 || !new(big.Rat).Quo(n, b).IsInt() {
				return errors.New("tool number outside schema multipleOf")
			}
		}
	}
	return nil
}
