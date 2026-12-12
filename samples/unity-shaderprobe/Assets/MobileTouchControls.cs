using System.Collections.Generic;
using UnityEngine;
#if ENABLE_INPUT_SYSTEM
using TouchContact = UnityEngine.InputSystem.EnhancedTouch.Touch;
using UnityEngine.InputSystem.EnhancedTouch;
#endif

public enum MobileAction { Interact, Attack, Ability, Menu }

public struct MobileTouchState
{
    public Vector2 Move;
    public Vector2 Look;
}

public sealed class MobileTouchControls : MonoBehaviour
{
    public event System.Action<MobileAction> Pressed;
    public MobileTouchState State { get; private set; }
    public float Sensitivity { get; set; } = 0.24f;
    public float Deadzone { get; set; } = 0.12f;
    public bool IsHeld(MobileAction action) => buttons.ContainsValue(action);

    const int NoFinger = -1;
    int moveFinger = NoFinger;
    int lookFinger = NoFinger;
    int sliderFinger = NoFinger;
    Vector2 origin;
    Vector2 joystick;
    string status = "";
    bool menu;
    readonly Dictionary<int, MobileAction> buttons = new Dictionary<int, MobileAction>();
    static readonly string[] Labels = { "Interagir", "Ataque", "Habilidade", "Menu" };

    Rect SafeArea
    {
        get
        {
            Rect safe = Screen.safeArea;
            return new Rect(safe.x, Screen.height - safe.yMax, safe.width, safe.height);
        }
    }

    float Scale => Mathf.Min(SafeArea.width / 960f, SafeArea.height / 540f);
    Vector2 GuiPosition(Vector2 screen) => new Vector2(screen.x, Screen.height - screen.y);

    Rect ButtonRect(MobileAction action)
    {
        Rect safe = SafeArea;
        float scale = Scale;
        if (action == MobileAction.Menu)
            return new Rect(safe.xMax - 119 * scale, safe.y + 14 * scale, 104 * scale, 47 * scale);
        return new Rect(safe.xMax - (116 + 108 * (int)action) * scale,
            safe.yMax - (action == MobileAction.Attack ? 100 : 74) * scale, 102 * scale, 54 * scale);
    }

    void Update()
    {
        Vector2 look = Vector2.zero;
#if ENABLE_INPUT_SYSTEM
        foreach (var touch in TouchContact.activeTouches)
        {
            if (touch.phase == UnityEngine.InputSystem.TouchPhase.Began)
                Begin(touch.touchId, GuiPosition(touch.screenPosition));
            if (touch.phase == UnityEngine.InputSystem.TouchPhase.Ended ||
                touch.phase == UnityEngine.InputSystem.TouchPhase.Canceled)
                End(touch.touchId);
            look += Track(touch.touchId, touch.screenPosition,
                touch.phase == UnityEngine.InputSystem.TouchPhase.Moved ? touch.delta : Vector2.zero);
        }
#else
        for (int i = 0; i < Input.touchCount; i++)
        {
            Touch touch = Input.GetTouch(i);
            int finger = touch.fingerId;
            Vector2 position = GuiPosition(touch.position);
            if (touch.phase == TouchPhase.Began)
                Begin(finger, position);
            else if (touch.phase == TouchPhase.Ended || touch.phase == TouchPhase.Canceled)
                End(finger);
            look += Track(finger, touch.position, touch.phase == TouchPhase.Moved ? touch.deltaPosition : Vector2.zero);
        }
#endif
        float threshold = Mathf.Clamp(Deadzone, 0, 0.95f);
        float magnitude = joystick.magnitude;
        Vector2 move = magnitude > threshold
            ? new Vector2(joystick.x, -joystick.y) * (Mathf.InverseLerp(threshold, 1, magnitude) / magnitude)
            : Vector2.zero;
        State = menu ? default : new MobileTouchState { Move = move, Look = look };
    }

    Vector2 Track(int finger, Vector2 position, Vector2 delta)
    {
        if (menu && finger == sliderFinger)
        {
            Rect slider = SensitivityRect;
            Sensitivity = Mathf.Lerp(0.05f, 0.7f, Mathf.InverseLerp(slider.xMin, slider.xMax, position.x));
        }
        if (finger == moveFinger)
            joystick = Vector2.ClampMagnitude((GuiPosition(position) - origin) / Mathf.Max(1, 67 * Scale), 1);
        return finger == lookFinger ? delta * (Sensitivity / Mathf.Max(0.01f, Scale)) : Vector2.zero;
    }

#if ENABLE_INPUT_SYSTEM
    void OnEnable() => EnhancedTouchSupport.Enable();

    void OnDisable()
    {
        EnhancedTouchSupport.Disable();
        OnApplicationFocus(false);
    }
#endif

    void Begin(int finger, Vector2 position)
    {
        if (menu && sliderFinger == NoFinger && SensitivityRect.Contains(position))
        {
            sliderFinger = finger;
            return;
        }
        for (int i = 0; i < Labels.Length; i++)
        {
            var action = (MobileAction)i;
            if (!ButtonRect(action).Contains(position))
                continue;
            buttons[finger] = action;
            if (action == MobileAction.Menu)
                menu = !menu;
            status = Labels[i];
            Debug.Log($"URM_TOUCH action={action} finger={finger}");
            Pressed?.Invoke(action);
            return;
        }
        Rect safe = SafeArea;
        if (menu || !safe.Contains(position))
            return;
        if (position.x < safe.center.x && position.y > safe.center.y && moveFinger == NoFinger)
        {
            origin = position;
            moveFinger = finger;
            Debug.Log($"URM_TOUCH joystick={finger}");
        }
        else if (position.x >= safe.center.x && lookFinger == NoFinger)
        {
            lookFinger = finger;
            Debug.Log($"URM_TOUCH camera={finger}");
        }
    }

    void End(int finger)
    {
        buttons.Remove(finger);
        if (finger == moveFinger)
        {
            moveFinger = NoFinger;
            joystick = Vector2.zero;
        }
        if (finger == lookFinger)
            lookFinger = NoFinger;
        if (finger == sliderFinger)
        {
            sliderFinger = NoFinger;
            Debug.Log(FormattableSensitivity());
        }
    }

    void OnApplicationFocus(bool focus)
    {
        if (focus)
            return;
        moveFinger = NoFinger;
        lookFinger = NoFinger;
        sliderFinger = NoFinger;
        joystick = Vector2.zero;
        buttons.Clear();
        State = default;
    }

    string FormattableSensitivity() => System.FormattableString.Invariant($"URM_TOUCH sensitivity={Sensitivity:F3}");

    Rect MenuPanel
    {
        get
        {
            Rect safe = SafeArea;
            float scale = Scale;
            return new Rect(safe.center.x - 165 * scale, safe.center.y - 66 * scale, 330 * scale, 132 * scale);
        }
    }

    Rect SensitivityRect
    {
        get
        {
            Rect panel = MenuPanel;
            float scale = Scale;
            return new Rect(panel.x + 32 * scale, panel.y + 69 * scale, panel.width - 64 * scale, 35 * scale);
        }
    }

    void OnGUI()
    {
        Rect safe = SafeArea;
        float scale = Scale;
        var style = new GUIStyle(GUI.skin.box) { alignment = TextAnchor.MiddleCenter,
            fontSize = Mathf.Max(12, Mathf.RoundToInt(18 * scale)) };
        for (int i = 0; i < Labels.Length; i++)
            GUI.Box(ButtonRect((MobileAction)i), Labels[i], style);
        Vector2 center = moveFinger == NoFinger
            ? new Vector2(safe.x + 106 * scale, safe.yMax - 104 * scale) : origin;
        float radius = 66 * scale;
        GUI.Box(new Rect(center.x - radius, center.y - radius, 2 * radius, 2 * radius), "", style);
        Vector2 thumb = center + joystick * radius;
        GUI.Box(new Rect(thumb.x - 25 * scale, thumb.y - 25 * scale, 50 * scale, 50 * scale), "●", style);
        if (!string.IsNullOrEmpty(status))
            GUI.Label(new Rect(safe.center.x - 110 * scale, safe.y + 15 * scale, 220 * scale, 42 * scale), status, style);
        if (!menu)
            return;
        Rect panel = MenuPanel;
        GUI.Box(panel, "", style);
        GUI.Label(new Rect(panel.x, panel.y + 15 * scale, panel.width, 35 * scale),
            $"Sensibilidade {Sensitivity:F2}", style);
        float value = GUI.HorizontalSlider(SensitivityRect, Sensitivity, 0.05f, 0.7f);
#if ENABLE_LEGACY_INPUT_MANAGER
        if (Input.touchCount == 0)
            Sensitivity = value;
#endif
    }
}
