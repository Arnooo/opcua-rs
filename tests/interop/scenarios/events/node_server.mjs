// node-opcua server for the events interop scenario: the same tank as the opcua-rs example
// `alarms_server` (Tank, Tank.Level, Tank.LevelAlarm, Tank.Emit).
//
// Environment: PORT, PKI_DIR. Prints "READY <endpoint url>" once listening.

import path from "node:path";
import { DataType, OPCUACertificateManager, OPCUAServer, SecurityPolicy, MessageSecurityMode, StatusCodes, Variant } from "node-opcua";

const port = Number(process.env.PORT || 4850);
const serverCertificateManager = new OPCUACertificateManager({
    automaticallyAcceptUnknownCertificate: true,
    rootFolder: process.env.PKI_DIR || path.resolve("pki-server"),
});
await serverCertificateManager.initialize();

const server = new OPCUAServer({
    port,
    host: "127.0.0.1",
    resourcePath: "/UA/Alarms",
    serverCertificateManager,
    securityPolicies: [SecurityPolicy.None],
    securityModes: [MessageSecurityMode.None],
    allowAnonymous: true,
});
await server.initialize();

const addressSpace = server.engine.addressSpace;
addressSpace.installAlarmsAndConditionsService();
const ns = addressSpace.registerNamespace("urn:opcua-rs:tank");

const tankEventType = ns.addEventType({ browseName: "TankEventType", subtypeOf: "BaseEventType" });
ns.addVariable({
    browseName: "Counter",
    dataType: "UInt32",
    modellingRule: "Mandatory",
    propertyOf: tankEventType,
    value: { dataType: DataType.UInt32, value: 0 },
});

const tank = ns.addObject({
    nodeId: "s=Tank",
    browseName: "Tank",
    organizedBy: addressSpace.rootFolder.objects,
    notifierOf: addressSpace.rootFolder.objects.server,
    eventNotifier: 1,
});
const level = ns.addVariable({
    nodeId: "s=Tank.Level",
    browseName: "Level",
    componentOf: tank,
    eventSourceOf: tank,
    dataType: "Double",
    accessLevel: "CurrentRead | CurrentWrite",
    userAccessLevel: "CurrentRead | CurrentWrite",
    value: { dataType: DataType.Double, value: 50 },
});
ns.instantiateExclusiveLimitAlarm("ExclusiveLevelAlarmType", {
    nodeId: "s=Tank.LevelAlarm",
    browseName: "LevelAlarm",
    conditionName: "LevelAlarm",
    componentOf: tank,
    conditionSource: level,
    inputNode: level,
    highHighLimit: 90,
    highLimit: 80,
    lowLimit: 20,
    lowLowLimit: 10,
    optionals: ["ConfirmedState", "Confirm", "ShelvingState", "MaxTimeShelved"],
    maxTimeShelved: 3600_000,
});

let counter = 0;
const emit = ns.addMethod(tank, {
    nodeId: "s=Tank.Emit",
    browseName: "Emit",
    inputArguments: [
        { name: "message", dataType: DataType.String },
        { name: "severity", dataType: DataType.UInt16 },
    ],
    outputArguments: [],
});
emit.bindMethod(async (args, _context) => {
    counter += 1;
    tank.raiseEvent(tankEventType, {
        message: { dataType: DataType.LocalizedText, value: { text: args[0].value } },
        severity: { dataType: DataType.UInt16, value: args[1].value },
        counter: new Variant({ dataType: DataType.UInt32, value: counter }),
    });
    return { statusCode: StatusCodes.Good, outputArguments: [] };
});

await server.start();
console.log(`READY opc.tcp://127.0.0.1:${port}/UA/Alarms`);
for (const sig of ["SIGINT", "SIGTERM"]) {
    process.on(sig, async () => {
        await server.shutdown();
        process.exit(0);
    });
}
