package baseline

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
)

// ValidatePackageJSON reports whether changing package.json from old to new only adds or changes
// scripts.test. Formatting-only changes are refused; every other key and script must be unchanged.
func ValidatePackageJSON(old, new []byte) error {
	oldObj, err := decodeJSONObject(old)
	if err != nil {
		return fmt.Errorf("existing package.json is not a valid JSON object: %v", err)
	}
	newObj, err := decodeJSONObject(new)
	if err != nil {
		return fmt.Errorf("new package.json is not a valid JSON object: %v", err)
	}
	if err := sameKeys("package.json", oldObj, newObj, "scripts"); err != nil {
		return err
	}
	for k, ov := range oldObj {
		if k == "scripts" {
			continue
		}
		if !reflect.DeepEqual(ov, newObj[k]) {
			return fmt.Errorf("package.json changed %q; only scripts.test may change", k)
		}
	}
	oldScripts, oldHas, err := scriptsOf(oldObj)
	if err != nil {
		return err
	}
	newScripts, newHas, err := scriptsOf(newObj)
	if err != nil {
		return err
	}
	if !newHas {
		return errors.New("package.json has no scripts object; only scripts.test may be added")
	}
	newTest, ok := newScripts["test"].(string)
	if !ok || strings.TrimSpace(newTest) == "" {
		return errors.New("package.json must set scripts.test to a non-empty command")
	}
	if oldHas {
		if err := sameKeys("package.json scripts", oldScripts, newScripts, "test"); err != nil {
			return err
		}
		for k, ov := range oldScripts {
			if k == "test" {
				continue
			}
			if !reflect.DeepEqual(ov, newScripts[k]) {
				return fmt.Errorf("package.json changed scripts.%s; only scripts.test may change", k)
			}
		}
	} else {
		for k := range newScripts {
			if k != "test" {
				return fmt.Errorf("package.json added scripts.%s; only scripts.test may be added", k)
			}
		}
	}
	if reflect.DeepEqual(oldObj, newObj) {
		return errors.New("package.json has no scripts.test change (formatting-only changes are not kept)")
	}
	return nil
}

func decodeJSONObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not a JSON object")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("trailing data after JSON object")
		}
		return nil, err
	}
	return m, nil
}

func scriptsOf(obj map[string]any) (map[string]any, bool, error) {
	val, ok := obj["scripts"]
	if !ok || val == nil {
		return nil, false, nil
	}
	scripts, ok := val.(map[string]any)
	if !ok {
		return nil, false, errors.New("package.json scripts is not a JSON object")
	}
	return scripts, true, nil
}

// sameKeys compares two objects ignoring one allowed key, naming any other added/removed keys.
func sameKeys(what string, oldObj, newObj map[string]any, allowed string) error {
	var changed []string
	for k := range oldObj {
		if k == allowed {
			continue
		}
		if _, ok := newObj[k]; !ok {
			changed = append(changed, "-"+k)
		}
	}
	for k := range newObj {
		if k == allowed {
			continue
		}
		if _, ok := oldObj[k]; !ok {
			changed = append(changed, "+"+k)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	sort.Strings(changed)
	return fmt.Errorf("%s added or removed keys other than %s: %s", what, allowed, strings.Join(changed, ", "))
}
