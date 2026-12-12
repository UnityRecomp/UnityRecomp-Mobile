#if ENABLE_INPUT_SYSTEM
using System;
using System.Runtime.InteropServices;
using UnityEngine;
using UnityEngine.InputSystem;
using UnityEngine.InputSystem.Layouts;
using UnityEngine.InputSystem.LowLevel;
using UnityEngine.InputSystem.Utilities;

[StructLayout(LayoutKind.Sequential)]
public struct URMTouchState : IInputStateTypeInfo
{
    public FourCC format => new FourCC('U', 'R', 'M', 'T');
    [InputControl(layout = "Vector2")] public Vector2 move;
    [InputControl(layout = "Vector2")] public Vector2 look;
    [InputControl(name = "interact", layout = "Button", format = "BIT", bit = 0)]
    [InputControl(name = "attack", layout = "Button", format = "BIT", bit = 1)]
    [InputControl(name = "ability", layout = "Button", format = "BIT", bit = 2)]
    [InputControl(name = "menu", layout = "Button", format = "BIT", bit = 3)]
    public uint buttons;
}

[InputControlLayout(stateType = typeof(URMTouchState))]
public sealed class URMTouchDevice : InputDevice { }

public sealed class MobileInputActions : IDisposable
{
    readonly MobileTouchControls controls;
    readonly InputDevice device;
    readonly InputActionAsset asset;
    readonly InputAction move;
    readonly InputAction look;
    readonly InputAction touchLook;
    readonly InputAction mouseLook;
    bool simultaneousMotion;
    bool simultaneousButtons;

    public MobileInputActions(MobileTouchControls source)
    {
        controls = source;
        InputSystem.RegisterLayout<URMTouchDevice>();
        device = InputSystem.AddDevice<URMTouchDevice>();
        asset = ScriptableObject.CreateInstance<InputActionAsset>();
        var map = new InputActionMap("Gameplay");
        move = map.AddAction("Locomotion", InputActionType.Value, expectedControlLayout: "Vector2");
        move.AddBinding("<URMTouchDevice>/move");
        move.AddBinding("<Gamepad>/leftStick");
        move.AddCompositeBinding("2DVector").With("Up", "<Keyboard>/w").With("Down", "<Keyboard>/s")
            .With("Left", "<Keyboard>/a").With("Right", "<Keyboard>/d");
        look = map.AddAction("Turn", InputActionType.Value, "<Gamepad>/rightStick", expectedControlLayout: "Vector2");
        touchLook = map.AddAction("Turn Touch", InputActionType.Value, "<URMTouchDevice>/look",
                                  expectedControlLayout: "Vector2");
        mouseLook = map.AddAction("Turn Mouse", InputActionType.Value, "<Mouse>/delta", expectedControlLayout: "Vector2");
        Button(map, "InteractLeft", "<URMTouchDevice>/interact", "<Mouse>/leftButton", "<Gamepad>/rightTrigger");
        Button(map, "TargetedActionLeft", "<URMTouchDevice>/attack", "<Keyboard>/e",
               "<Mouse>/leftButton", "<Gamepad>/rightTrigger");
        Button(map, "Ability 2", "<URMTouchDevice>/ability", "<Keyboard>/f", "<Gamepad>/leftTrigger");
        Button(map, "Settings Menu", "<URMTouchDevice>/menu", "<Keyboard>/escape", "<Gamepad>/start");
        asset.AddActionMap(map);
        asset.Enable();
        Debug.Log("URM_INPUT_READY EnhancedTouch Gameplay");
    }

    static void Button(InputActionMap map, string name, params string[] bindings)
    {
        var action = map.AddAction(name, InputActionType.Button);
        foreach (var binding in bindings)
            action.AddBinding(binding);
        action.performed += context => Debug.Log($"URM_INPUT_ACTION name={context.action.name} control={context.control.path}");
    }

    public MobileTouchState Read()
    {
        var input = controls.State;
        var state = new URMTouchState { move = input.Move, look = input.Look };
        for (int i = 0; i < 4; i++)
            if (controls.IsHeld((MobileAction)i))
                state.buttons |= 1u << i;
        InputSystem.QueueStateEvent(device, state);
        bool multipleButtons = state.buttons != 0 && (state.buttons & (state.buttons - 1)) != 0;
        if (multipleButtons && !simultaneousButtons)
            Debug.Log($"URM_INPUT_BUTTONS mask={state.buttons}");
        simultaneousButtons = multipleButtons;
        Vector2 movement = move.ReadValue<Vector2>();
        Vector2 touchTurn = touchLook.ReadValue<Vector2>();
        if (movement != Vector2.zero && touchTurn != Vector2.zero && !simultaneousMotion)
        {
            simultaneousMotion = true;
            Debug.Log($"URM_INPUT_MOTION move={movement} turn={touchTurn}");
        }
        if (simultaneousMotion && movement == Vector2.zero && touchTurn == Vector2.zero)
        {
            simultaneousMotion = false;
            Debug.Log("URM_INPUT_NEUTRAL");
        }
        return new MobileTouchState
        {
            Move = movement,
            Look = touchTurn + mouseLook.ReadValue<Vector2>() * controls.Sensitivity
                + look.ReadValue<Vector2>() * (135 * Time.unscaledDeltaTime)
        };
    }

    public void Dispose()
    {
        asset.Disable();
        InputSystem.RemoveDevice(device);
        UnityEngine.Object.Destroy(asset);
    }
}
#endif
