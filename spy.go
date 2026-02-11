package happnd

import (
	"bytes"
	"fmt"
	"path"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"
)

const Anything = "*"

// testSpies maps a test name (string) to a set of spies (map[*Spy]bool)
var testSpies = sync.Map{}

// CallRecord stores detailed information about a single function call.
type CallRecord struct {
	CallerComponent string
	CallerMethod    string
	CalleeComponent string
	CalleeMethod    string
	CalleeFile      string
	CalleeFileName  string // Just the filename
	CalleeLine      int
	Params          []any
}

// failureRecord stores information about a failed assertion.
type failureRecord struct {
	failedAssertion *CalledFunc
	reason          string
	actualCount     int // Add actual count for better graph annotations
	mismatchedCall  *CallRecord
}

type Spy struct {
	calls           []*CallRecord
	failures        []*failureRecord // Stores info about all failed expectations.
	mu              *sync.RWMutex
	unexpectedCalls []*CallRecord // Temporarily stores unexpected calls for graph drawing.
	owner           any           // El struct que contiene este Spy (para búsqueda de dependencies)
	ownerTypeName   string        // Nombre del tipo owner auto-detectado (ej: "test.Car")
}

func NewSpy() *Spy {
	return &Spy{
		calls: make([]*CallRecord, 0),
		mu:    &sync.RWMutex{},
	}
}

func (s *Spy) Called(function any) *CalledFunc {
	if s == nil {
		return &CalledFunc{
			err: fmt.Errorf("happnd: Called() invoked on nil Spy - ensure your struct embeds *happnd.Spy and is initialized with happnd.NewSpy()"),
		}
	}

	v := reflect.ValueOf(function)
	if v.Kind() != reflect.Func {
		return &CalledFunc{
			err: fmt.Errorf("Called() expects a function, but received a value of type %T", function),
		}
	}

	fullName := runtime.FuncForPC(v.Pointer()).Name()
	calleeComponent, methodName := splitFullFuncName(fullName)

	// Encontrar el Spy correcto buscando en los campos del owner
	targetSpy := s
	callerComponent := ""

	// Usar ownerTypeName si está disponible (auto-detectado), o extraer de owner
	ownerComponentName := s.ownerTypeName
	if ownerComponentName == "" && s.owner != nil {
		ownerType := reflect.TypeOf(s.owner)
		if ownerType.Kind() == reflect.Ptr {
			ownerType = ownerType.Elem()
		}
		if ownerType.Kind() == reflect.Struct {
			ownerPkgName := path.Base(ownerType.PkgPath())
			ownerComponentName = fmt.Sprintf("%s.%s", ownerPkgName, ownerType.Name())
		}
	}

	if ownerComponentName != "" {
		// Si el método pertenece a un struct diferente, buscarlo en los campos del owner
		if calleeComponent != ownerComponentName {
			// Solo buscar si tenemos un owner concreto (no solo el tipo)
			if s.owner != nil {
				ownerValue := reflect.ValueOf(s.owner)
				if ownerValue.Kind() == reflect.Ptr {
					ownerValue = ownerValue.Elem()
				}

				foundSpy := findSpyForMethod(ownerValue, methodName)
				if foundSpy != nil {
					targetSpy = foundSpy
				}
			}

			// Establecer caller component solo para métodos de otros structs
			callerComponent = ownerComponentName
		}
		// Si el método pertenece al mismo struct, no validamos caller
		// (el test puede llamar directamente a car.StartEngine sin pasar por car)
	}

	return &CalledFunc{
		times:           1,
		funcName:        methodName,
		callerComponent: callerComponent,
		spy:             targetSpy,
	}
}

// findSpyForMethod busca en los campos de un struct cuál tiene el método especificado
func findSpyForMethod(structValue reflect.Value, methodName string) *Spy {
	for i := 0; i < structValue.NumField(); i++ {
		field := structValue.Field(i)

		// Verificar si el campo tiene el método
		if field.Kind() == reflect.Ptr && field.Type().Kind() == reflect.Ptr {
			// Verificar si este tipo tiene el método
			if method, ok := field.Type().MethodByName(methodName); ok && method.Name == methodName {
				// Encontramos el campo que tiene este método
				// Ahora extraer el Spy de este campo
				// Usar reflection directamente sin Interface() para campos privados
				spy := extractSpyDirectly(field)
				if spy != nil {
					return spy
				}
			}
		}

		// También verificar campos que no sean punteros
		if field.Kind() == reflect.Struct && field.CanAddr() {
			if method, ok := field.Addr().Type().MethodByName(methodName); ok && method.Name == methodName {
				spy := extractSpyDirectly(field.Addr())
				if spy != nil {
					return spy
				}
			}
		}
	}

	return nil
}

// extractSpyDirectly extrae el Spy directamente navegando por los campos con reflection
func extractSpyDirectly(fieldValue reflect.Value) *Spy {
	// Si es un puntero, desreferenciarlo
	if fieldValue.Kind() == reflect.Ptr {
		if fieldValue.IsNil() {
			return nil
		}
		fieldValue = fieldValue.Elem()
	}

	if fieldValue.Kind() != reflect.Struct {
		return nil
	}

	// Buscar el campo Spy embebido
	spyPtrType := reflect.TypeOf((*Spy)(nil))
	spyValueType := reflect.TypeOf(Spy{})

	for i := 0; i < fieldValue.NumField(); i++ {
		field := fieldValue.Field(i)

		// Verificar si este campo es de tipo *Spy (puntero)
		if field.Type() == spyPtrType && !field.IsNil() {
			// Convertir el reflect.Value a *Spy usando unsafe.Pointer
			return (*Spy)(unsafe.Pointer(field.Pointer()))
		}

		// Verificar si este campo es de tipo Spy (valor)
		if field.Type() == spyValueType {
			// Retornar la dirección del valor
			if field.CanAddr() {
				return (*Spy)(unsafe.Pointer(field.Addr().Pointer()))
			}
		}
	}

	return nil
}

// extractSpyFromField extrae el campo Spy embebido de un struct
func extractSpyFromField(st any) *Spy {
	v := reflect.ValueOf(st)
	if v.Kind() == reflect.Ptr {
		v = v.Elem()
	}

	if v.Kind() != reflect.Struct {
		return nil
	}

	t := v.Type()
	spyPtrType := reflect.TypeOf((*Spy)(nil))
	spyValueType := reflect.TypeOf(Spy{})

	for i := 0; i < v.NumField(); i++ {
		field := v.Field(i)
		fieldType := t.Field(i)

		// Verificar si es un campo embebido de tipo *Spy (puntero)
		if fieldType.Anonymous && field.Type() == spyPtrType {
			if field.CanInterface() {
				if spy, ok := field.Interface().(*Spy); ok {
					return spy
				}
			}
		}

		// Verificar si es un campo embebido de tipo Spy (valor)
		if fieldType.Anonymous && field.Type() == spyValueType {
			if field.CanAddr() {
				// Retornar la dirección del valor Spy
				return field.Addr().Interface().(*Spy)
			}
		}

		// También verificar campos nombrados de tipo *Spy
		if field.Type() == spyPtrType {
			if field.CanInterface() {
				if spy, ok := field.Interface().(*Spy); ok {
					return spy
				}
			}
		}

		// También verificar campos nombrados de tipo Spy (valor)
		if field.Type() == spyValueType {
			if field.CanAddr() {
				return field.Addr().Interface().(*Spy)
			}
		}
	}

	return nil
}

type CalledFunc struct {
	expectedArgs []any

	callerComponent    string
	alternativeCallers []string
	funcName           string
	err                error
	times              int
	spy                *Spy
}

func (a *CalledFunc) Times(n int) *CalledFunc {
	if a.err != nil {
		return a
	}
	a.times = n
	return a
}

func (a *CalledFunc) Once() *CalledFunc {
	return a.Times(1)
}

func (a *CalledFunc) WithParams(params ...any) *CalledFunc {
	if a.err != nil {
		return a
	}
	a.expectedArgs = params
	return a
}

// By specifies the expected caller of the function.
// It accepts a struct (to auto-detect "Package.That") or a string (explicit name).
func (a *CalledFunc) By(caller any) *CalledFunc {
	if a.err != nil {
		return a
	}

	if name, ok := caller.(string); ok {
		a.callerComponent = name
		a.alternativeCallers = nil
		return a
	}

	t := reflect.TypeOf(caller)
	if t != nil {
		if t.Kind() == reflect.Ptr {
			t = t.Elem()
		}
		if t.Kind() == reflect.Struct {
			pkgPath := t.PkgPath()
			pkgName := path.Base(pkgPath)
			a.callerComponent = fmt.Sprintf("%s.%s", pkgName, t.Name())
			a.alternativeCallers = nil
		}
	}
	return a
}

// From is an alias for By, improving readability (e.g. "Received(start).From(caller)").
func (a *CalledFunc) From(caller any) *CalledFunc {
	return a.By(caller)
}

func (m *Spy) WatchCall(params ...any) {
	// Auto-initialize if needed
	if m == nil {
		panic("happnd: WatchCall called on nil Spy - ensure your struct embeds happnd.Spy")
	}

	// Lazy initialization: si calls es nil, inicializar
	if m.calls == nil {
		m.calls = make([]*CallRecord, 0)
		m.failures = make([]*failureRecord, 0)
	}

	// Auto-detect owner si aún no está establecido
	if m.owner == nil && m.ownerTypeName == "" {
		m.autoDetectOwner()
	}

	// Registrar este Spy en el registro del test actual
	if testID := getTestID(); testID != "" {
		val, _ := testSpies.LoadOrStore(testID, &sync.Map{})
		val.(*sync.Map).Store(m, true)
	}

	// We look up to 5 frames up the stack to find the test function.
	// 0: runtime.Callers, 1: WatchCall, 2: Callee (e.g., DoWork), 3: Caller (e.g., Test function or another method)
	pcs := make([]uintptr, 5)
	n := runtime.Callers(2, pcs)
	if n < 1 {
		panic("could not get caller information")
	}

	frames := runtime.CallersFrames(pcs[:n])
	calleeFrame, _ := frames.Next() // This is the function that called WatchCall
	callerFrame, _ := frames.Next() // This is the immediate caller of the callee

	calleeComponent, calleeMethod := splitFullFuncName(calleeFrame.Function)
	callerComponent, callerMethod := splitFullFuncName(callerFrame.Function)

	// If the immediate caller is not a test function, it might be a method called by the test.
	// We walk up the stack to find the actual test function that initiated the call chain.
	if !strings.HasPrefix(callerMethod, "Test") {
		nextFrame, more := frames.Next()
		if more && strings.HasPrefix(splitFullFuncName(nextFrame.Function)) {
			callerComponent, callerMethod = splitFullFuncName(nextFrame.Function)
		}
	} else if n < 2 {
		callerComponent, callerMethod = "Unknown", "Unknown"
	}

	m.ensureMu()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, &CallRecord{
		CallerComponent: callerComponent,
		CallerMethod:    callerMethod,
		CalleeComponent: calleeComponent,
		CalleeMethod:    calleeMethod,
		CalleeFile:      calleeFrame.File,
		CalleeFileName:  path.Base(calleeFrame.File),
		CalleeLine:      calleeFrame.Line,
		Params:          params,
	})
}

func (m *Spy) ensureMu() {
	if m.mu == nil {
		newMu := &sync.RWMutex{}
		// Use atomic CAS to safely initialize the mutex
		ptr := (*unsafe.Pointer)(unsafe.Pointer(&m.mu))
		atomic.CompareAndSwapPointer(ptr, nil, unsafe.Pointer(newMu))
	}
}

// autoDetectOwner detecta automáticamente el struct que contiene este Spy
func (m *Spy) autoDetectOwner() {
	// Obtener el frame del método que llamó a WatchCall
	pcs := make([]uintptr, 3)
	n := runtime.Callers(3, pcs) // Skip: runtime.Callers, autoDetectOwner, WatchCall
	if n < 1 {
		return
	}

	frames := runtime.CallersFrames(pcs[:n])
	calleeFrame, _ := frames.Next()

	// Obtener información del método
	fullName := calleeFrame.Function
	if fullName == "" {
		return
	}

	// Extraer el tipo del receiver del método
	// Por ejemplo: "github.com/user/pkg.(*Car).StartEngine" -> queremos Car
	lastDot := strings.LastIndex(fullName, ".")
	if lastDot == -1 {
		return
	}

	beforeMethod := fullName[:lastDot]
	lastSlash := strings.LastIndex(beforeMethod, "/")
	var componentPart string
	if lastSlash != -1 {
		componentPart = beforeMethod[lastSlash+1:]
	} else {
		componentPart = beforeMethod
	}

	// Limpiar (*Tipo) a Tipo
	componentPart = strings.ReplaceAll(componentPart, "(*", "")
	componentPart = strings.ReplaceAll(componentPart, ")", "")

	// Ahora tenemos algo como "test.Car"
	// Guardar esta información para búsqueda posterior
	// No podemos obtener el puntero al receiver directamente, pero podemos
	// marcar que el owner fue auto-detectado y usar el tipo
	m.ownerTypeName = componentPart
}

func (m *Spy) Clear() {
	m.ensureMu()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failures = nil
	m.calls = make([]*CallRecord, 0)
	m.unexpectedCalls = nil
}

func (m *Spy) TotalCalls() int {
	if m.mu == nil {
		return 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.calls)
}

// checkAndGetCommonPackage iterates through all recorded calls to see if they share a single common package.
func (m *Spy) checkAndGetCommonPackage() (string, bool) {
	if len(m.calls) == 0 {
		return "", true // No calls, so vacuously true.
	}

	var commonPackage string

	// Helper to extract package from a component name like "main.MyStruct"
	getPackage := func(componentName string) string {
		parts := strings.Split(componentName, ".")
		if len(parts) > 1 {
			return parts[0]
		}
		return "" // No package found
	}

	commonPackage = getPackage(m.calls[0].CalleeComponent)

	for _, call := range m.calls {
		if getPackage(call.CalleeComponent) != commonPackage || getPackage(call.CallerComponent) != commonPackage {
			return "", false // Found a different package
		}
	}
	return commonPackage, true
}

// verifyExpectations checks each assertion against the recorded calls, consuming them if they match.
func (m *Spy) verifyExpectations(calls map[string][]*CallRecord, assertions []*CalledFunc) []string {
	var errs []string
	m.failures = make([]*failureRecord, 0) // Reset failures for this run.

	for _, assertion := range assertions {
		if assertion.err != nil {
			errs = append(errs, assertion.err.Error())
			continue
		}

		allCallsForFunc := calls[assertion.funcName]
		matchingCalls := m.filterMatchingCalls(allCallsForFunc, assertion)
		actualCount := len(matchingCalls)

		if actualCount != assertion.times {
			// For error reporting, get all calls for this function name from the original map.
			errMsg := m.buildMismatchedCallError(assertion, actualCount, allCallsForFunc)
			errs = append(errs, errMsg)
			m.addFailure(assertion, errMsg, actualCount, allCallsForFunc)
			// If the function was called but with the wrong parameters,
			// consume those calls to prevent them from being reported as "unexpected".
			if actualCount == 0 && len(allCallsForFunc) > 0 {
				delete(calls, assertion.funcName)
			} else if actualCount > 0 {
				// Consume the calls that did match to prevent them from being reported as unexpected,
				// even though the count was wrong.
				delete(calls, assertion.funcName)
			}
		} else { // actualCount == assertion.times
			// Consume the verified calls from the main map
			m.consumeMatchingCalls(calls, assertion.funcName, matchingCalls)
		}
	}
	return errs
}

func (m *Spy) addFailure(a *CalledFunc, reason string, actualCount int, allCallsForFunc []*CallRecord) {
	failure := &failureRecord{
		failedAssertion: a,
		reason:          reason,
		actualCount:     actualCount,
	}
	// If it's a parameter mismatch, find the first call that was mismatched to annotate it in the graph.
	if actualCount == 0 && len(allCallsForFunc) > 0 {
		failure.mismatchedCall = allCallsForFunc[0]
	}

	m.failures = append(m.failures, failure)
}

// checkUnexpectedCalls checks for any calls that were not consumed during verification.
func (m *Spy) checkUnexpectedCalls(calls map[string][]*CallRecord) error {
	unexpectedCount := 0
	m.unexpectedCalls = make([]*CallRecord, 0)
	var unexpectedDetails []string
	for _, remainingCalls := range calls {
		if len(remainingCalls) > 0 {
			for _, call := range remainingCalls {
				// Ignorar llamadas hechas directamente por el test (no requieren verificación)
				if strings.HasPrefix(call.CallerMethod, "Test") {
					continue
				}

				unexpectedCount++
				callLocation := fmt.Sprintf("%s:%d", call.CalleeFileName, call.CalleeLine)
				nodeName := fmt.Sprintf("%s.%s", call.CalleeComponent, call.CalleeMethod)
				callStr := fmt.Sprintf("%s: %s%sunexpected call: %s%s%s", callLocation, bold, red, nodeName, formatArgs(call.Params), reset)
				unexpectedDetails = append(unexpectedDetails, callStr)
				m.unexpectedCalls = append(m.unexpectedCalls, call)
			}
		}
	}
	if unexpectedCount > 0 {
		return fmt.Errorf("found %d unexpected call(s):\n- %s", unexpectedCount, strings.Join(unexpectedDetails, "\n- "))
	}
	return nil
}

// buildMismatchedCallError creates a detailed error message for a failed assertion.
func (m *Spy) buildMismatchedCallError(a *CalledFunc, actualCount int, allRecordedCallsForFunc []*CallRecord) string {
	cleanName := a.funcName // We don't clean it here to keep package info for the text error
	if actualCount == 0 {
		if len(allRecordedCallsForFunc) > 0 {
			// If a specific caller was expected, the error is about the caller mismatch.
			if a.callerComponent != "" {
				callersFound := make(map[string]bool)
				var firstMismatchLocation string
				for _, call := range allRecordedCallsForFunc {
					// Only consider calls that would have otherwise matched on parameters
					if paramsMatch(a.expectedArgs, call.Params) {
						callersFound[call.CallerComponent] = true
					}
				}
				if len(callersFound) > 0 {
					// Find the location of the first call that caused this mismatch
					for _, call := range allRecordedCallsForFunc {
						if paramsMatch(a.expectedArgs, call.Params) {
							firstMismatchLocation = fmt.Sprintf("%s:%d: ", call.CalleeFileName, call.CalleeLine)
							break
						}
					}
					var foundCallerNames []string
					for name := range callersFound {
						foundCallerNames = append(foundCallerNames, fmt.Sprintf("'%s'", name))
					}
					return fmt.Sprintf("%sexpected '%s' to be called by '%s', but it was called by %s instead.", firstMismatchLocation, cleanName, a.callerComponent, strings.Join(foundCallerNames, ", "))
				}
			}
			// Otherwise, the error is about mismatched arguments.
			expectedArgsStr := "with any arguments"
			if len(a.expectedArgs) > 0 {
				expectedArgsStr = fmt.Sprintf("with arguments %v", a.expectedArgs)
			}

			var receivedCallsStr strings.Builder
			for i, call := range allRecordedCallsForFunc {
				if len(call.Params) == 0 {
					fmt.Fprintf(&receivedCallsStr, "\n    - Call %d: (no arguments)", i+1)
				} else {
					fmt.Fprintf(&receivedCallsStr, "\n    - Call %d: %v", i+1, call.Params)
				}
			}
			// Prepend the location of the first recorded call for this function.
			location := fmt.Sprintf("%s:%d: ", allRecordedCallsForFunc[0].CalleeFileName, allRecordedCallsForFunc[0].CalleeLine)
			return fmt.Sprintf("%sexpected '%s' to be called %d time(s) %s, but it was called 0 times with those arguments. %d call(s) were recorded with different arguments:%s", location, cleanName, a.times, expectedArgsStr, len(allRecordedCallsForFunc), receivedCallsStr.String())
		}
		return fmt.Sprintf("expected '%s' to be called %d time(s), but it was not called.", cleanName, a.times)
	}
	// For call count mismatches, point to the first call.
	location := fmt.Sprintf("%s:%d: ", allRecordedCallsForFunc[0].CalleeFileName, allRecordedCallsForFunc[0].CalleeLine)
	return fmt.Sprintf("%sexpected '%s' to be called %d time(s), but it was called %d time(s)", location, cleanName, a.times, actualCount)
}

func (m *Spy) filterMatchingCalls(recordedCalls []*CallRecord, a *CalledFunc) []*CallRecord {
	if len(recordedCalls) == 0 {
		return nil
	}

	// Start with all recorded calls for the function.
	matchingCalls := recordedCalls

	// If a specific caller is expected, filter by it first.
	if a.callerComponent != "" {
		matchingCalls = filterByCaller(matchingCalls, a.callerComponent)
	}

	// If specific arguments are expected, filter by them.
	if len(a.expectedArgs) > 0 {
		var paramMatchingCalls []*CallRecord
		for _, call := range matchingCalls {
			if paramsMatch(a.expectedArgs, call.Params) {
				paramMatchingCalls = append(paramMatchingCalls, call)
			}
		}
		matchingCalls = paramMatchingCalls
	}
	return matchingCalls
}

// filterByCaller filters a slice of CallRecords, returning only those made by the specified callerComponent.
func filterByCaller(calls []*CallRecord, callerComponent string) []*CallRecord {
	var filtered []*CallRecord
	for _, call := range calls {
		if isCallerMatch(callerComponent, call.CallerComponent) {
			filtered = append(filtered, call)
		}
	}
	return filtered
}

func isCallerMatch(expected, actual string) bool {
	if expected == actual {
		return true
	}

	expectedPkg, expectedType := splitPackageAndType(expected)
	actualPkg, actualType := splitPackageAndType(actual)

	if expectedPkg != actualPkg {
		return false
	}

	// Heuristic: If the expected type name contains the actual type name,
	// it might be a wrapper/delegate.
	// e.g. "CarSpy" contains "Car" -> True (Expected wrapper, actual delegate)
	if strings.Contains(expectedType, actualType) {
		return true
	}

	return false
}

func splitPackageAndType(component string) (string, string) {
	lastDot := strings.LastIndex(component, ".")
	if lastDot == -1 {
		return "", component
	}
	return component[:lastDot], component[lastDot+1:]
}

func (m *Spy) consumeMatchingCalls(allCalls map[string][]*CallRecord, funcName string, callsToConsume []*CallRecord) {
	if len(callsToConsume) == 0 {
		return
	}

	// Create a set of pointers for quick lookup of calls to consume.
	consumeSet := make(map[*CallRecord]bool, len(callsToConsume))
	for _, call := range callsToConsume {
		consumeSet[call] = true
	}

	// Get the original slice of calls for this function.
	originalCalls := allCalls[funcName]
	// Create a new slice to hold the calls that are not consumed.
	var remainingCalls []*CallRecord
	for _, call := range originalCalls {
		if !consumeSet[call] {
			remainingCalls = append(remainingCalls, call)
		}
	}

	allCalls[funcName] = remainingCalls
}

func paramsMatch(expected, actual []any) bool {
	if len(expected) != len(actual) {
		return false
	}

	for i, exp := range expected {
		act := actual[i]
		if exp == Anything {
			continue
		}
		if matcher, ok := exp.(Matcher); ok {
			if !matcher.Matches(act) {
				return false
			}
		} else if !reflect.DeepEqual(exp, act) {
			return false
		}
	}
	return true
}

func cleanFuncName(fullName string, stripPackage bool) string {
	fullName = strings.TrimSuffix(fullName, "-fm")
	if stripPackage {
		parts := strings.Split(fullName, ".")
		if len(parts) > 1 {
			return strings.Join(parts[1:], ".") // Keep struct and method, remove package
		}
	}
	return fullName
}

func splitFullFuncName(fullName string) (component, method string) {
	if fullName == "" {
		return "Unknown", "Unknown"
	}
	fullName = strings.TrimSuffix(fullName, "-fm")

	// Find the last dot, which separates the method name from the type.
	lastDotIndex := strings.LastIndex(fullName, ".")
	if lastDotIndex == -1 {
		return "Unknown", fullName // Should not happen with method calls
	}

	methodName := fullName[lastDotIndex+1:]
	componentPath := fullName[:lastDotIndex] // e.g., "github.com/user/project/main.(*DogStub)"

	// Find the last part of the path, which is the component name with package.
	lastSlashIndex := strings.LastIndex(componentPath, "/")
	componentWithPackage := componentPath[lastSlashIndex+1:] // e.g., "main.(*DogStub)"

	// Keep the component name with package, but clean up pointer indicators.
	componentWithPackage = strings.ReplaceAll(componentWithPackage, "(*", "")
	componentWithPackage = strings.ReplaceAll(componentWithPackage, ")", "")
	return componentWithPackage, methodName
}

// --- Matchers ---

type Matcher interface {
	Matches(x any) bool
	String() string
}

func Assert(that ...*CalledFunc) (bool, error) {
	if len(that) == 0 {
		return true, nil // No expectations, so nothing to check.
	}

	// Usar solo los Spys involucrados en las expectativas
	spySet := make(map[*Spy]bool)
	for _, assertion := range that {
		if assertion.spy != nil {
			spySet[assertion.spy] = true
		}
	}

	// Incluir también los Spys registrados para el test actual
	if testID := getTestID(); testID != "" {
		if val, ok := testSpies.Load(testID); ok {
			val.(*sync.Map).Range(func(key, value any) bool {
				spySet[key.(*Spy)] = true
				return true
			})
		}
	}

	// Recolectar TODAS las llamadas de TODOS los Spys en un árbol unificado
	var allCalls []*CallRecord
	for spy := range spySet {
		if spy.mu != nil {
			spy.mu.RLock()
			allCalls = append(allCalls, spy.calls...)
			spy.mu.RUnlock()
		}
	}

	// Crear un Spy virtual que contiene el árbol unificado
	virtualSpy := &Spy{
		calls:           allCalls,
		failures:        make([]*failureRecord, 0),
		unexpectedCalls: nil,
	}

	// Group recorded calls by function name for efficient lookup.
	callsByFunc := make(map[string][]*CallRecord)
	for _, call := range virtualSpy.calls {
		callsByFunc[call.CalleeMethod] = append(callsByFunc[call.CalleeMethod], call)
	}

	// Create a mutable copy of the grouped calls to work with.
	copiedCalls := make(map[string][]*CallRecord, len(callsByFunc))
	for funcName, calls := range callsByFunc {
		callsCopy := make([]*CallRecord, len(calls))
		copy(callsCopy, calls)
		copiedCalls[funcName] = callsCopy
	}

	errs := virtualSpy.verifyExpectations(copiedCalls, that)

	// Check for unexpected calls *after* verifying expectations.
	if unexpectedErr := virtualSpy.checkUnexpectedCalls(copiedCalls); unexpectedErr != nil {
		errs = append(errs, unexpectedErr.Error())
	}

	if len(errs) > 0 {
		// On failure, generate the graph and include it in the error.
		commonPackage, allSame := virtualSpy.checkAndGetCommonPackage()
		var graph string
		if allSame {
			graph = virtualSpy.DrawGraph(commonPackage)
		} else {
			graph = virtualSpy.DrawGraph("") // Pass empty string if packages are mixed
		}
		errorReport := fmt.Sprintf("\nfound %d error(s) during expectation assertion:\n- %s", len(errs), strings.Join(errs, "\n- "))
		return false, fmt.Errorf("%s%s", graph, errorReport)
	}

	return true, nil
}

// CallerScope helps group expectations by a common caller.
type CallerScope struct {
	caller any
}

// From creates a CallerScope to group expectations from a specific caller.
// Usage: happnd.From(car).Assert(...)
func From(caller any) *CallerScope {
	return &CallerScope{caller: caller}
}

// Assert verifies that the expectations occurred, all originating from the scope's caller.
func (cs *CallerScope) Happened(expectations ...*CalledFunc) (bool, error) {
	for _, exp := range expectations {
		exp.By(cs.caller)
	}
	return Assert(expectations...)
}

func getTestID() string {
	b := make([]byte, 64)
	b = b[:runtime.Stack(b, false)]
	b = bytes.TrimPrefix(b, []byte("goroutine "))
	b = b[:bytes.IndexByte(b, ' ')]
	return string(b)
}
