// Package wiretest describes a log line as it is written, for the tests
// that hold each log to the fields of its version.
package wiretest

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Shape is the JSON a value of v's type is written as: each field's name
// and what it holds, in order of name, with a ? after one that is left out
// when empty. It is read from the JSON itself, so it follows whatever a
// tag or a type's own marshalling makes of a field, and a change that
// leaves the lines as they were leaves it too.
func Shape(v any) string {
	full := reflect.New(reflect.TypeOf(v)).Elem()
	fill(full)
	return shape(marshal(full.Interface()), marshal(reflect.Zero(reflect.TypeOf(v)).Interface()))
}

func marshal(v any) map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		panic(fmt.Sprintf("%s: %v", b, err))
	}
	return m
}

// fill gives every field a value that is not its zero.
func fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		v.SetString("s")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1.5)
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0))
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem())
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			v.Set(reflect.ValueOf(time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)))
			return
		}
		for i := range v.NumField() {
			if v.Field(i).CanSet() {
				fill(v.Field(i))
			}
		}
	default:
		panic("wiretest: a field of kind " + v.Kind().String() + ": say here how to fill it")
	}
}

func shape(full, zero map[string]any) string {
	var out []string
	for name, val := range full {
		s := name + " " + kind(val)
		if _, there := zero[name]; !there {
			s += "?"
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func kind(v any) string {
	switch v := v.(type) {
	case string:
		if _, err := time.Parse(time.RFC3339Nano, v); err == nil {
			return "time"
		}
		return "string"
	case float64:
		return "number"
	case bool:
		return "bool"
	case []any:
		if len(v) == 0 {
			return "[]"
		}
		return "[" + kind(v[0]) + "]"
	case map[string]any:
		return "{" + shape(v, v) + "}"
	case nil:
		return "null"
	}
	return fmt.Sprintf("%T", v)
}
