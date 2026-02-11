package happnd

import (
	"fmt"
	"path"
	"reflect"
	"runtime"
)

// That creates a StructAssertion for the given caller.
// It accepts a struct instance (to auto-detect "Package.That") or a string (explicit name).
func That(caller any) *StructAssertion {
	if name, ok := caller.(string); ok {
		return &StructAssertion{callerComponent: name}
	}

	t := reflect.TypeOf(caller)
	if t == nil {
		return &StructAssertion{
			err: fmt.Errorf("That() expects a non-nil value"),
		}
	}
	if t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return &StructAssertion{
			err: fmt.Errorf("That() expects a struct or string, but received a value of type %T", caller),
		}
	}

	pkgName := path.Base(t.PkgPath())
	componentName := fmt.Sprintf("%s.%s", pkgName, t.Name())

	return &StructAssertion{callerComponent: componentName}
}

type StructAssertion struct {
	callerComponent string
	err             error
	spy             *Spy
}

func (sa *StructAssertion) Called(function any) *CalledFunc {
	if sa.err != nil {
		return &CalledFunc{err: sa.err}
	}

	if sa.spy != nil {
		cf := sa.spy.Called(function)
		if cf.err != nil {
			return cf
		}
		cf.callerComponent = sa.callerComponent
		return cf
	}

	// Static usage (no spy instance)
	v := reflect.ValueOf(function)
	if v.Kind() != reflect.Func {
		return &CalledFunc{
			err: fmt.Errorf("Called() expects a function, but received a value of type %T", function),
		}
	}

	fullName := runtime.FuncForPC(v.Pointer()).Name()
	_, methodName := splitFullFuncName(fullName)

	return &CalledFunc{
		times:           1,
		funcName:        methodName,
		callerComponent: sa.callerComponent,
		spy:             nil,
	}
}
