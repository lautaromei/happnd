package test

import (
	"fmt"
	"testing"

	"github.com/lautaromei/happnd"
)

// --- Interfaces del Sistema ---

type IEngine interface {
	Start() error
	CheckOilLevel() int
}

type IFuelSystem interface {
	CheckFuelLevel() int
	InjectFuel(amount int)
}

type IDashboard interface {
	ShowMessage(message string)
	UpdateSpeed(speed int)
}

type IGPS interface {
	SetDestination(address string)
	CalculateRoute(from, to string) string
}

// --- Spies (Implementaciones para Test) ---

type EngineSpy struct {
	happnd.Spy
}

func (e *EngineSpy) Start() error {
	e.WatchCall()
	return nil
}

func (e *EngineSpy) CheckOilLevel() int {
	e.WatchCall()
	return 100
}

type FuelSystemSpy struct {
	happnd.Spy
}

func (fs *FuelSystemSpy) CheckFuelLevel() int {
	fs.WatchCall()
	return 75
}

func (fs *FuelSystemSpy) InjectFuel(amount int) {
	fs.WatchCall(amount)
}

type DashboardSpy struct {
	happnd.Spy
}

func (d *DashboardSpy) ShowMessage(message string) {
	d.WatchCall(message)
}

func (d *DashboardSpy) UpdateSpeed(speed int) {
	d.WatchCall(speed)
}

type GPSSpy struct {
	happnd.Spy
}

func (g *GPSSpy) SetDestination(address string) {
	g.WatchCall(address)
}

func (g *GPSSpy) CalculateRoute(from, to string) string {
	g.WatchCall(from, to)
	return "Route calculated"
}

// --- Implementación Real (Sin Spies) ---

type Car struct {
	engine     IEngine
	fuelSystem IFuelSystem
	dashboard  IDashboard
	gps        IGPS
}

// StartEngine arranca el coche realizando múltiples verificaciones
func (c *Car) StartEngine() error {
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
	c.dashboard.UpdateSpeed(speed)
	c.fuelSystem.InjectFuel(speed / 10) // Inyecta combustible según velocidad
}

// NavigateTo usa el GPS para navegar
func (c *Car) NavigateTo(destination string) {
	route := c.gps.CalculateRoute("Current Location", destination)
	c.dashboard.ShowMessage(route)
}

// --- CarSpy (Wrapper para Test) ---

type CarSpy struct {
	*Car
	happnd.Spy
}

func (c *CarSpy) StartEngine() error {
	//c.WatchCall()
	return c.Car.StartEngine()
}

func (c *CarSpy) Drive(speed int) {
	//c.WatchCall(speed)
	c.Car.Drive(speed)
}

func (c *CarSpy) NavigateTo(destination string) {
	//c.WatchCall(destination)
	c.Car.NavigateTo(destination)
}

// --- Tests ---

// Test exitoso: todo funciona como se espera
func TestCar_StartEngine_Success(t *testing.T) {
	// ✨ Sin NewSpy(), sin Bind(), sin Reset() - todo automático!
	engine := &EngineSpy{}
	fuelSystem := &FuelSystemSpy{}
	dashboard := &DashboardSpy{}
	realCar := &Car{
		engine:     engine,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
	}
	car := &CarSpy{Car: realCar}

	err := car.StartEngine()
	if err != nil {
		t.Fatalf("No debería haber error: %v", err)
	}

	// ✨ car.Called() detecta automáticamente el Spy correcto y valida el caller
	ok, happenedErr := happnd.Assert(
		car.Called(fuelSystem.CheckFuelLevel).Once(),
		car.Called(engine.CheckOilLevel).Once(),
		car.Called(engine.Start).Once(),
		car.Called(dashboard.ShowMessage).WithParams("Engine started").Once(),
	)

	if !ok {
		t.Fatalf("Las llamadas esperadas no ocurrieron: %v", happenedErr)
	}
}

// Test usando .By() para evitar el wrapper CarSpy
func TestCar_StartEngine_NoSpyWrapper(t *testing.T) {
	engine := &EngineSpy{}
	fuelSystem := &FuelSystemSpy{}
	dashboard := &DashboardSpy{}

	// Usamos el struct real directamente, sin CarSpy
	car := &Car{
		engine:     engine,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
	}

	_ = car.StartEngine()

	// Usamos .By(car) para indicar explícitamente quién esperamos que haga la llamada
	ok, happenedErr := happnd.Assert(
		fuelSystem.Called(fuelSystem.CheckFuelLevel).By(car).Once(),
		engine.Called(engine.CheckOilLevel).By(car).Once(),
		engine.Called(engine.Start).By(car).Once(),
		dashboard.Called(dashboard.ShowMessage).WithParams("Engine started").By(car).Once(),
	)

	if !ok {
		t.Fatalf("Las llamadas esperadas no ocurrieron: %v", happenedErr)
	}
}

// Test demostrando la sintaxis mejorada para mayor legibilidad
func TestCar_StartEngine_ReadableSyntax(t *testing.T) {
	engine := &EngineSpy{}
	fuelSystem := &FuelSystemSpy{}
	dashboard := &DashboardSpy{}
	car := &Car{
		engine:     engine,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
	}

	_ = car.StartEngine()

	// Opción 2: Agrupar por caller usando happnd.From(car)
	// Esto evita repetir .By(car) en cada línea y deja claro quién es el actor principal
	ok, err := happnd.From(car).Happened(
		fuelSystem.Called(fuelSystem.CheckFuelLevel).Once(),
		engine.Called(engine.CheckOilLevel).Once(),
		engine.Called(engine.Start).Once(),
		dashboard.Called(dashboard.ShowMessage).WithParams("Engine started").Once(),
	)

	if !ok {
		t.Fatalf("Falló sintaxis agrupada happnd.From(): %v", err)
	}
}

// Test usando happnd.That() para sintaxis estática
func TestCar_StartEngine_StructSyntax(t *testing.T) {
	engine := &EngineSpy{}
	fuelSystem := &FuelSystemSpy{}
	dashboard := &DashboardSpy{}
	car := &Car{
		engine:     engine,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
	}

	_ = car.StartEngine()

	ok, happenedErr := happnd.Assert(
		happnd.That(car).Called(fuelSystem.CheckFuelLevel).Once(),
		happnd.That(car).Called(engine.CheckOilLevel).Once(),
		happnd.That(car).Called(engine.Start).Once(),
		happnd.That(car).Called(dashboard.ShowMessage).WithParams("Engine started").Once(),
	)

	if !ok {
		t.Fatalf("Las llamadas esperadas no ocurrieron: %v", happenedErr)
	}
}

// Test que falla: olvidamos verificar una llamada
func TestCar_StartEngine_MissingExpectation(t *testing.T) {
	engine := &EngineSpy{}
	fuelSystem := &FuelSystemSpy{}
	dashboard := &DashboardSpy{}
	realCar := &Car{
		engine:     engine,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
	}
	car := &CarSpy{Car: realCar}

	_ = car.StartEngine()

	// ❌ Olvidamos verificar engine.CheckOilLevel()
	ok, happenedErr := happnd.Assert(
		car.Called(car.StartEngine).Once(),
		car.Called(fuelSystem.CheckFuelLevel).Once(),
		car.Called(engine.Start).Once(),
		car.Called(dashboard.ShowMessage).WithParams("Engine started").Once(),
		car.Called(engine.CheckOilLevel).Once(),
	)

	if ok {
		t.Fatal("El test debería fallar porque hay una llamada no verificada")
	}

	// Mostrar el error con el graph
	t.Logf("Error esperado (mostrando graph):\n%v", happenedErr)
}

// Test que falla: parámetros incorrectos
func TestCar_Drive_WrongParameters(t *testing.T) {
	fuelSystem := &FuelSystemSpy{}
	dashboard := &DashboardSpy{}

	realCar := &Car{
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
	}
	car := &CarSpy{Car: realCar}

	car.Drive(100)

	// ❌ Esperamos velocidad 80 pero fue 100
	ok, happenedErr := happnd.Assert(
		car.Called(dashboard.UpdateSpeed).WithParams(80).Once(),
		car.Called(dashboard.UpdateSpeed).WithParams(80).Once(),
		car.Called(fuelSystem.InjectFuel).WithParams(10).Once(),
	)

	if ok {
		t.Fatal("El test debería fallar por parámetros incorrectos")
	}

	t.Logf("Error esperado (parámetros incorrectos):\n%v", happenedErr)
}

// Test complejo: flujo completo con navegación
func TestCar_CompleteJourney_Success(t *testing.T) {

	engine := &EngineSpy{}
	fuelSystem := &FuelSystemSpy{}
	dashboard := &DashboardSpy{}
	gps := &GPSSpy{}
	realCar := &Car{
		engine:     engine,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
		gps:        gps,
	}
	car := &CarSpy{Car: realCar}

	// Flujo completo: arrancar, navegar y conducir
	_ = car.StartEngine()
	car.NavigateTo("Plaza Mayor 1, Madrid")
	car.Drive(60)
	car.Drive(80)

	ok, happenedErr := happnd.Assert(
		car.Called(fuelSystem.CheckFuelLevel).Once(),
		car.Called(engine.CheckOilLevel).Once(),
		car.Called(engine.Start).Once(),
		car.Called(dashboard.ShowMessage).WithParams("Engine started").Once(),

		// Navegación
		car.Called(gps.CalculateRoute).WithParams("Current Location", "Plaza Mayor 1, Madrid").Once(),
		car.Called(dashboard.ShowMessage).WithParams("Route calculated").Once(),

		// Conducción
		car.Called(dashboard.UpdateSpeed).WithParams(60).Once(),
		car.Called(fuelSystem.InjectFuel).WithParams(6).Once(),

		car.Called(dashboard.UpdateSpeed).WithParams(80).Once(),
		car.Called(fuelSystem.InjectFuel).WithParams(8).Once(),
	)

	if !ok {
		t.Fatalf("El viaje completo no ocurrió como se esperaba: %v", happenedErr)
	}
}

// Test que falla: número incorrecto de llamadas
func TestCar_Drive_WrongCallCount(t *testing.T) {
	fuelSystem := &FuelSystemSpy{}
	dashboard := &DashboardSpy{}

	realCar := &Car{
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
	}
	car := &CarSpy{Car: realCar}

	// Conducimos 3 veces
	car.Drive(60)
	car.Drive(80)
	car.Drive(100)

	// ❌ Esperamos solo 2 llamadas pero hubo 3
	ok, happenedErr := happnd.Assert(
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
	engine := &EngineSpy{}
	fuelSystem := &FuelSystemSpy{}
	dashboard := &DashboardSpy{}
	gps := &GPSSpy{}

	realCar := &Car{
		engine:     engine,
		fuelSystem: fuelSystem,
		dashboard:  dashboard,
		gps:        gps,
	}
	car := &CarSpy{Car: realCar}

	// Flujo real: arrancar, navegar y conducir
	_ = car.StartEngine()
	car.NavigateTo("Plaza Mayor 1, Madrid")
	car.Drive(60)
	car.Drive(120) // Conducimos a 120 en vez de 80

	ok, happenedErr := happnd.Assert(
		// Arranque del motor
		car.Called(car.StartEngine).Once(),
		car.Called(fuelSystem.CheckFuelLevel).Once(),
		// FALTA: car.Called(engine.CheckOilLevel).Once()
		car.Called(engine.Start).Once(),
		car.Called(dashboard.ShowMessage).WithParams("Engine started").Once(),

		// Navegación
		car.Called(gps.CalculateRoute).WithParams("Current Location", "Plaza Mayor 1, Madrid").Once(),
		car.Called(dashboard.ShowMessage).WithParams("Route calculated").Once(),

		car.Called(dashboard.UpdateSpeed).WithParams(60).Once(),
		car.Called(fuelSystem.InjectFuel).WithParams(6).Once(),

		car.Called(dashboard.UpdateSpeed).WithParams(120).Once(),
		// FALTA: car.Called(fuelSystem.InjectFuel).WithParams(12).Once()
	)

	if ok {
		t.Fatal("El test debería fallar por múltiples errores")
	}

	t.Logf("Error esperado (flujo complejo con múltiples errores):\n%v", happenedErr)
}
