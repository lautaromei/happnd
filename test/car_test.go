package test

import (
	"fmt"
	"testing"

	"github.com/lautaromei/happnd"
)

// --- Sistema de Coche con múltiples componentes ---

// Engine representa el motor del coche
type Engine struct {
	*happnd.Spy
}

func (e *Engine) Called(function any) *happnd.CalledFunc {
	return e.Spy.Called(function)
}

func (e *Engine) Start() error {
	e.WatchCall()
	return nil
}

func (e *Engine) CheckOilLevel() int {
	e.WatchCall()
	return 100
}

// FuelSystem maneja el combustible
type FuelSystem struct {
	*happnd.Spy
}

func (fs *FuelSystem) CheckFuelLevel() int {
	fs.WatchCall()
	return 75
}

func (fs *FuelSystem) InjectFuel(amount int) {
	fs.WatchCall(amount)
}

// Dashboard muestra información al conductor
type Dashboard struct {
	*happnd.Spy
}

func (d *Dashboard) ShowMessage(message string) {
	d.WatchCall(message)
}

func (d *Dashboard) UpdateSpeed(speed int) {
	d.WatchCall(speed)
}

// GPS sistema de navegación
type GPS struct {
	*happnd.Spy
}

func (g *GPS) SetDestination(address string) {
	g.WatchCall(address)
}

func (g *GPS) CalculateRoute(from, to string) string {
	g.WatchCall(from, to)
	return "Route calculated"
}

// Car es el componente principal que coordina todo
type Car struct {
	*happnd.Spy
	engine     *Engine
	fuelSystem *FuelSystem
	dashboard  *Dashboard
	gps        *GPS
}

// StartEngine arranca el coche realizando múltiples verificaciones
func (c *Car) StartEngine() error {
	c.WatchCall()

	// Verificar nivel de combustible
	fuelLevel := c.fuelSystem.CheckFuelLevel()
	if fuelLevel < 10 {
		c.dashboard.ShowMessage("Low fuel!")
		return fmt.Errorf("fuel too low")
	}

	// Verificar aceite
	oilLevel := c.engine.CheckOilLevel()
	if oilLevel < 20 {
		c.dashboard.ShowMessage("Low oil!")
		return fmt.Errorf("oil too low")
	}

	// Arrancar motor
	if err := c.engine.Start(); err != nil {
		return err
	}

	c.dashboard.ShowMessage("Engine started")
	return nil
}

// Drive conduce el coche a cierta velocidad
func (c *Car) Drive(speed int) {
	c.WatchCall(speed)
	c.dashboard.UpdateSpeed(speed)
	c.fuelSystem.InjectFuel(speed / 10) // Inyecta combustible según velocidad
}

// NavigateTo usa el GPS para navegar
func (c *Car) NavigateTo(destination string) {
	c.WatchCall(destination)
	route := c.gps.CalculateRoute("Current Location", destination)
	c.dashboard.ShowMessage(route)
}

// --- Tests ---

// Test exitoso: todo funciona como se espera
func TestCar_StartEngine_Success(t *testing.T) {
	// Cada struct tiene su propio Spy
	engine := &Engine{Spy: happnd.NewSpy()}
	fuelSystem := &FuelSystem{Spy: happnd.NewSpy()}
	dashboard := &Dashboard{Spy: happnd.NewSpy()}
	car := &Car{
		Spy:        happnd.NewSpy(),
		engine:     engine,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
	}

	// ✨ Una sola llamada configura todos los owners
	happnd.Bind(car, engine, fuelSystem, dashboard)

	err := car.StartEngine()
	if err != nil {
		t.Fatalf("No debería haber error: %v", err)
	}

	// ✨ car.Spy.Called() detecta automáticamente el Spy correcto y valida el caller
	ok, happenedErr := happnd.Happened(
		car.Called(car.StartEngine).Once(),
		car.Called(fuelSystem.CheckFuelLevel).Once(),
		car.Called(engine.CheckOilLevel).Once(),
		engine.Called(engine.Start).Once(),
		car.Called(dashboard.ShowMessage).WithParams("Engine started").Once(),
	)

	if !ok {
		t.Fatalf("Las llamadas esperadas no ocurrieron: %v", happenedErr)
	}
}

// Test que falla: olvidamos verificar una llamada
func TestCar_StartEngine_MissingExpectation(t *testing.T) {
	spy := happnd.NewSpy()

	engine := &Engine{Spy: spy}
	fuelSystem := &FuelSystem{Spy: spy}
	dashboard := &Dashboard{Spy: spy}

	car := &Car{
		Spy:        spy,
		engine:     engine,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
	}

	_ = car.StartEngine()

	// ❌ Olvidamos verificar engine.CheckOilLevel()
	ok, happenedErr := happnd.Happened(
		car.Called(car.StartEngine).Once(),
		car.Called(fuelSystem.CheckFuelLevel).Once(),
		car.Called(engine.Start).Once(),
		car.Called(dashboard.ShowMessage).WithParams("Engine started").Once(),
		//car.Called(engine.CheckOilLevel).Once(),
	)

	if ok {
		t.Fatal("El test debería fallar porque hay una llamada no verificada")
	}

	// Mostrar el error con el graph
	t.Logf("Error esperado (mostrando graph):\n%v", happenedErr)
}

// Test que falla: parámetros incorrectos
func TestCar_Drive_WrongParameters(t *testing.T) {
	spy := happnd.NewSpy()

	fuelSystem := &FuelSystem{Spy: spy}
	dashboard := &Dashboard{Spy: spy}

	car := &Car{
		Spy:        spy,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
	}

	car.Drive(100)

	// ❌ Esperamos velocidad 80 pero fue 100
	ok, happenedErr := happnd.Happened(
		car.Called(car.Drive).WithParams(80).Once(), // Incorrecto
		car.Called(dashboard.UpdateSpeed).WithParams(100).Once(),
		car.Called(fuelSystem.InjectFuel).WithParams(10).Once(),
	)

	if ok {
		t.Fatal("El test debería fallar por parámetros incorrectos")
	}

	t.Logf("Error esperado (parámetros incorrectos):\n%v", happenedErr)
}

// Test complejo: flujo completo con navegación
func TestCar_CompleteJourney_Success(t *testing.T) {
	// Spy compartido (verboso pero explícito)
	spy := happnd.NewSpy()

	engine := &Engine{Spy: spy}
	fuelSystem := &FuelSystem{Spy: spy}
	dashboard := &Dashboard{Spy: spy}
	gps := &GPS{Spy: spy}
	car := &Car{
		Spy:        spy,
		engine:     engine,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
		gps:        gps,
	}

	// Flujo completo: arrancar, navegar y conducir
	_ = car.StartEngine()
	car.NavigateTo("Plaza Mayor 1, Madrid")
	car.Drive(60)
	car.Drive(80)

	// ✨ Nueva API: car.Called(method) super claro!
	ok, happenedErr := happnd.Happened(
		// Arranque del motor
		car.Called(car.StartEngine).Once(),
		car.Called(fuelSystem.CheckFuelLevel).Once(),
		car.Called(engine.CheckOilLevel).Once(),
		car.Called(engine.Start).Once(),
		car.Called(dashboard.ShowMessage).WithParams("Engine started").Once(),

		// Navegación
		car.Called(car.NavigateTo).WithParams("Plaza Mayor 1, Madrid").Once(),
		car.Called(gps.CalculateRoute).WithParams("Current Location", "Plaza Mayor 1, Madrid").Once(),
		car.Called(dashboard.ShowMessage).WithParams("Route calculated").Once(),

		// Conducción
		car.Called(car.Drive).WithParams(60).Once(),
		car.Called(dashboard.UpdateSpeed).WithParams(60).Once(),
		car.Called(fuelSystem.InjectFuel).WithParams(6).Once(),

		car.Called(car.Drive).WithParams(80).Once(),
		car.Called(dashboard.UpdateSpeed).WithParams(80).Once(),
		car.Called(fuelSystem.InjectFuel).WithParams(8).Once(),
	)

	if !ok {
		t.Fatalf("El viaje completo no ocurrió como se esperaba: %v", happenedErr)
	}
}

// Test que falla: número incorrecto de llamadas
func TestCar_Drive_WrongCallCount(t *testing.T) {
	spy := happnd.NewSpy()

	fuelSystem := &FuelSystem{Spy: spy}
	dashboard := &Dashboard{Spy: spy}

	car := &Car{
		Spy:        spy,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
	}

	// Conducimos 3 veces
	car.Drive(60)
	car.Drive(80)
	car.Drive(100)

	// ❌ Esperamos solo 2 llamadas pero hubo 3
	ok, happenedErr := happnd.Happened(
		car.Called(car.Drive).Times(2), // Incorrecto, hubo 3
		car.Called(dashboard.UpdateSpeed).Times(3),
		car.Called(fuelSystem.InjectFuel).Times(3),
	)

	if ok {
		t.Fatal("El test debería fallar por número incorrecto de llamadas")
	}

	t.Logf("Error esperado (número incorrecto de llamadas):\n%v", happenedErr)
}

// Test complejo que falla: múltiples errores en el flujo
func TestCar_CompleteJourney_WithErrors(t *testing.T) {
	spy := happnd.NewSpy()

	engine := &Engine{Spy: spy}
	fuelSystem := &FuelSystem{Spy: spy}
	dashboard := &Dashboard{Spy: spy}
	gps := &GPS{Spy: spy}

	car := &Car{
		Spy:        spy,
		engine:     engine,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
		gps:        gps,
	}

	// Flujo real: arrancar, navegar y conducir
	_ = car.StartEngine()
	car.NavigateTo("Plaza Mayor 1, Madrid")
	car.Drive(60)
	car.Drive(120) // Conducimos a 120 en vez de 80

	// ❌ Múltiples errores:
	// 1. Olvidamos verificar engine.CheckOilLevel
	// 2. Esperamos velocidad 80 pero fue 120
	// 3. Olvidamos verificar la segunda inyección de combustible
	ok, happenedErr := happnd.Happened(
		// Arranque del motor
		car.Called(car.StartEngine).Once(),
		car.Called(fuelSystem.CheckFuelLevel).Once(),
		// FALTA: car.Called(engine.CheckOilLevel).Once()
		car.Called(engine.Start).Once(),
		car.Called(dashboard.ShowMessage).WithParams("Engine started").Once(),

		// Navegación
		car.Called(car.NavigateTo).WithParams("Plaza Mayor 1, Madrid").Once(),
		car.Called(gps.CalculateRoute).WithParams("Current Location", "Plaza Mayor 1, Madrid").Once(),
		car.Called(dashboard.ShowMessage).WithParams("Route calculated").Once(),

		// Primera conducción - OK
		car.Called(car.Drive).WithParams(60).Once(),
		car.Called(dashboard.UpdateSpeed).WithParams(60).Once(),
		car.Called(fuelSystem.InjectFuel).WithParams(6).Once(),

		// Segunda conducción - ERROR en velocidad
		car.Called(car.Drive).WithParams(80).Once(), // ❌ Esperamos 80 pero fue 120
		car.Called(dashboard.UpdateSpeed).WithParams(120).Once(),
		// FALTA: car.Called(fuelSystem.InjectFuel).WithParams(12).Once()
	)

	if ok {
		t.Fatal("El test debería fallar por múltiples errores")
	}

	t.Logf("Error esperado (flujo complejo con múltiples errores):\n%v", happenedErr)
}
