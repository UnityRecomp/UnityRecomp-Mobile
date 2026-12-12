using System;
using System.Collections;
using System.IO;
using System.Text;
using UnityEngine;
using UnityEngine.InputSystem;
using UnityEngine.InputSystem.Controls;
using UnityEngine.InputSystem.LowLevel;

// V15: the game's real InputActionAsset (UniversalInputActions, extracted from global-metadata.dat) driven through
// virtual Gamepad / Keyboard / Mouse devices, the same devices a mobile touch layer would feed. Every binding the
// asset has on those devices is pressed and released; the action's response is recorded. No action is renamed,
// added or rebound: the asset is used exactly as the game ships it.
public static class InputMappingProbe
{
    public const string AssetFile = "input_actions.json";

    public static IEnumerator Run(string dir)
    {
        string output = Path.Combine(dir, "out-" + SystemInfo.graphicsDeviceType);
        Directory.CreateDirectory(output);
        var rows = new StringBuilder("map\taction\ttype\tpath\tresult\tvalue_pressed\tvalue_released\n");
        InputActionAsset asset = null;
        Gamepad pad = null;
        Keyboard keyboard = null;
        Mouse mouse = null;
        try
        {
            asset = InputActionAsset.FromJson(File.ReadAllText(Path.Combine(dir, AssetFile)));
            InputSystem.settings.updateMode = InputSettings.UpdateMode.ProcessEventsManually;
            pad = InputSystem.AddDevice<Gamepad>("URMTouchGamepad");
            keyboard = InputSystem.AddDevice<Keyboard>("URMTouchKeyboard");
            mouse = InputSystem.AddDevice<Mouse>("URMTouchMouse");
            // Only the virtual devices: a physical controller on the phone cannot change the result.
            asset.devices = new InputDevice[] { pad, keyboard, mouse };
            asset.Enable();
            InputSystem.Update();
            foreach (var map in asset.actionMaps)
            foreach (var action in map.actions)
            foreach (var binding in action.bindings)
            {
                if (binding.isComposite) continue;
                string path = binding.effectivePath;
                InputDevice device = path.StartsWith("<Gamepad>") ? pad : path.StartsWith("<Keyboard>") ? keyboard
                    : path.StartsWith("<Mouse>") ? mouse : null;
                if (device == null) continue;
                string result;
                float on = 0, off = 0;
                var control = InputControlPath.TryFindControl(device, path);
                if (control == null)
                    result = "NO_CONTROL";
                else if (control is AnyKeyControl)
                    result = "SYNTHETIC_CONTROL";  // anyKey is derived from every key, not a writable state bit
                else
                {
                    Write(device, control, true);
                    InputSystem.Update();
                    on = Magnitude(action);
                    bool performed = action.WasPerformedThisFrame() || action.IsPressed();
                    Write(device, control, false);
                    InputSystem.Update();
                    off = Magnitude(action);
                    bool active = action.type == InputActionType.Button ? performed : on > 0.5f;
                    result = active && off < 0.1f ? "PASS" : "FAIL";
                }
                rows.Append($"{map.name}\t{action.name}\t{action.type}\t{path}\t{result}\t{on:R}\t{off:R}\n");
            }
        }
        catch (Exception e)
        {
            rows.Append($"ERROR\t{e.GetType().Name}\t{e.Message.Replace('\t', ' ').Replace('\n', ' ')}\n");
        }
        finally
        {
            asset?.Disable();
            if (pad != null) InputSystem.RemoveDevice(pad);
            if (keyboard != null) InputSystem.RemoveDevice(keyboard);
            if (mouse != null) InputSystem.RemoveDevice(mouse);
            InputSystem.settings.updateMode = InputSettings.UpdateMode.ProcessEventsInDynamicUpdate;
        }
        File.WriteAllText(Path.Combine(output, "input_results.tsv"), rows.ToString());
        Debug.Log("URM_INPUT done");
        yield break;
    }

    static float Magnitude(InputAction action)
    {
        object v = action.ReadValueAsObject();
        switch (v)
        {
            case Vector2 v2: return v2.magnitude;
            case float f: return Mathf.Abs(f);
            case double d: return (float)Math.Abs(d);
            case int i: return Math.Abs(i);
            default: return action.IsPressed() ? 1 : 0;
        }
    }

    // One state event per press/release on the device that owns the control. Stick directions (leftStick/up ...)
    // are derived from the stick's 2D value, so the parent stick is written instead.
    static void Write(InputDevice device, InputControl control, bool on)
    {
        using (StateEvent.From(device, out var ev))
        {
            if (control.parent is StickControl stick && control != stick)
            {
                var dir = control.name == "up" ? Vector2.up : control.name == "down" ? Vector2.down
                    : control.name == "left" ? Vector2.left : control.name == "right" ? Vector2.right : Vector2.zero;
                stick.WriteValueIntoEvent(on ? dir * 0.9f : Vector2.zero, ev);
            }
            else if (control is Vector2Control v2)
                v2.WriteValueIntoEvent(on ? new Vector2(0.9f, 0.3f) : Vector2.zero, ev);
            else if (control is ButtonControl button)
                button.WriteValueIntoEvent(on ? 1f : 0f, ev);
            else if (control is AxisControl axis)
                axis.WriteValueIntoEvent(on ? 1f : 0f, ev);
            else
                throw new NotSupportedException($"control {control.path} ({control.GetType().Name})");
            InputSystem.QueueEvent(ev);
        }
    }
}
