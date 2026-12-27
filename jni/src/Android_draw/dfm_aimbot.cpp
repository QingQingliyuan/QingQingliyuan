#include "dfm_aimbot.h"

#include "Offsets.h"
#include "config.h"
#include "draw.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <limits>
#include <mutex>
#include <random>
#include <thread>
#include <utility>

namespace
{
    constexpr std::chrono::milliseconds kWorkerPeriod(8);
    constexpr std::chrono::milliseconds kTargetSettleTime(50);
    constexpr float kRadiansToDegrees = 57.2957795131f;
    constexpr float kGyroScale = 0.42f;
    constexpr ImU32 kRangeColor = UINT32_C(0x3CFFFFFF);
    constexpr ImU32 kTargetLineColor = UINT32_C(0x5000FF00);
    constexpr ImU32 kTargetCircleColor = UINT32_C(0xC800FF00);
    constexpr ImU32 kPredictionLineColor = UINT32_C(0x7800B4FF);
    constexpr ImU32 kPredictionFillColor = UINT32_C(0xB400B4FF);
    constexpr ImU32 kPredictionCircleColor = UINT32_C(0x8C00B4FF);

    enum AimPoint : size_t
    {
        Head,
        Neck,
        Pelvis,
        LeftShoulder,
        LeftElbow,
        LeftHand,
        RightShoulder,
        RightElbow,
        RightHand,
        LeftHip,
        LeftKnee,
        LeftFoot,
        RightHip,
        RightKnee,
        RightFoot
    };

    struct RuntimeConfig
    {
        bool enabled = false;
        bool overlayEnabled = false;
        bool coordAssist = false;
        bool autoTrigger = false;
        int runMode = 0;
        int touchMode = 0;
        int fireBtnX = 0;
        int fireBtnY = 0;
        bool humanized = true;
        bool invertX = false;
        bool invertY = false;
        int bonePriority = 0;
        int targetPriority = 0;
        bool scopeTrigger = true;
        bool fireTrigger = true;
        bool continuous = true;
        bool ignoreDown = true;
        int range = 300;
        int strength = 50;
        float bulletSpeed = 60000.0f;
        float predictionFactor = 1.5f;
        float recoilStrength = 1.5f;
        bool visibility = true;
    };

    struct Target
    {
        uintptr_t actor = 0;
        bool valid = false;
        Vector3 point{};
        Vector3 velocity{};
        float distance = 0.0f;
    };

    struct WorkerSnapshot
    {
        RuntimeConfig config{};
        Target target{};
        MinimalViewInfo view{};
        bool frameValid = false;
        bool firing = false;
        bool scoping = false;
    };

    bool IsFinite(float value)
    {
        return std::isfinite(value);
    }

    bool IsFinite(const Vector3 &value)
    {
        return IsFinite(value.x) &&
               IsFinite(value.y) &&
               IsFinite(value.z);
    }

    Vector3 Add(
        const Vector3 &left,
        const Vector3 &right)
    {
        return Vector3(
            left.x + right.x,
            left.y + right.y,
            left.z + right.z);
    }

    Vector3 Scale(
        const Vector3 &value,
        float factor)
    {
        return Vector3(
            value.x * factor,
            value.y * factor,
            value.z * factor);
    }

    Vector3 Lerp(
        const Vector3 &from,
        const Vector3 &to,
        float amount)
    {
        return Add(
            from,
            Scale(
                Vector3(
                    to.x - from.x,
                    to.y - from.y,
                    to.z - from.z),
                amount));
    }

    float RecoilPitchCoefficient(float fieldOfView)
    {
        if (fieldOfView > 100.0f)
            return 0.2f;
        if (fieldOfView > 80.0f)
            return 0.3f;
        if (fieldOfView > 60.0f)
            return 0.4f;
        if (fieldOfView > 30.0f)
            return 0.5f;
        if (fieldOfView > 10.0f)
            return 0.0f;
        return 0.7f;
    }

    bool CalculateBallisticAimPoint(
        const Target &target,
        const RuntimeConfig &runtime,
        const MinimalViewInfo &view,
        bool firing,
        Vector3 &point)
    {
        if (!target.valid ||
            !IsFinite(target.point) ||
            !IsFinite(target.velocity) ||
            !IsFinite(target.distance) ||
            target.distance < 0.0f ||
            !IsFinite(runtime.bulletSpeed) ||
            runtime.bulletSpeed <= 1.0f)
        {
            return false;
        }

        // 与“三角洲”一致：距离为米、UE 坐标和速度为厘米，飞行时间
        // 使用 distance / (bulletSpeed / 100)。随后加入目标速度、重力
        // 下坠补偿，并在开火时按当前 FOV 下压目标点。
        const float flyTime =
            target.distance /
            (runtime.bulletSpeed / 100.0f);
        const float dropCompensation =
            490.0f * flyTime * flyTime;
        if (!IsFinite(flyTime) ||
            !IsFinite(dropCompensation))
        {
            return false;
        }

        point = Add(
            target.point,
            Scale(
                target.velocity,
                flyTime * runtime.predictionFactor));
        point.z += dropCompensation;
        if (firing)
        {
            point.z -=
                target.distance *
                runtime.recoilStrength *
                RecoilPitchCoefficient(view.FOV);
        }
        return IsFinite(point);
    }

    float Clamp(float value, float minimum, float maximum)
    {
        return std::max(minimum, std::min(value, maximum));
    }

    int Clamp(int value, int minimum, int maximum)
    {
        return std::max(minimum, std::min(value, maximum));
    }

    uint64_t NowMilliseconds()
    {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }

    RuntimeConfig ReadRuntimeConfig()
    {
        RuntimeConfig result;
        result.overlayEnabled = config.aimbot || config.dfm_coord_assist;
        result.enabled = result.overlayEnabled && config.dfm_run_mode != 0;
        result.coordAssist = config.dfm_coord_assist;
        result.autoTrigger = config.dfm_auto_trigger;
        result.runMode = config.dfm_run_mode;
        result.touchMode = config.touch_mode;
        result.fireBtnX = config.dfm_fire_btn_x;
        result.fireBtnY = config.dfm_fire_btn_y;
        result.humanized = config.aim_humanized || (config.touch_mode == 1);
        result.invertX = config.aim_invert_x;
        result.invertY = config.aim_invert_y;
        result.bonePriority = config.aim_bone_priority;
        result.targetPriority = config.aim_target_priority;
        result.scopeTrigger = config.aim_scope_trigger;
        result.fireTrigger = config.aim_fire_trigger;
        result.continuous = config.aim_continuous;
        result.ignoreDown = config.aim_ignore_down;
        result.range = Clamp(config.aim_range, 20, 500);
        result.strength = Clamp(config.aim_strength, 1, 100);
        result.bulletSpeed = static_cast<float>(
            Clamp(config.aim_bullet_speed, 1000.0f, 200000.0f));
        result.predictionFactor = Clamp(
            config.aim_prediction_factor,
            0.1f,
            5.0f);
        result.recoilStrength = Clamp(
            config.aim_recoil_strength,
            0.0f,
            8.0f);
        result.visibility = config.model_miss_prevention;
        return result;
    }

    class KernelTouchController
    {
    public:
        ~KernelTouchController()
        {
            Restore();
        }

        bool Ensure()
        {
            if (!driver || !driver->is_kernel_driver_connected())
                return false;
            if (!inited_ && abs_ScreenX > 0 && abs_ScreenY > 0)
                inited_ = driver->touch_init(abs_ScreenX, abs_ScreenY);
            return inited_;
        }

        void MoveDelta(float dx, float dy)
        {
            if (!Ensure() || abs_ScreenX <= 0 || abs_ScreenY <= 0)
                return;

            const float marginX = 120.0f;
            const float marginY = 100.0f;
            const float resetX = static_cast<float>(abs_ScreenX) * 0.72f;
            const float resetY = static_cast<float>(abs_ScreenY) * 0.55f;

            if (!touchDown_)
            {
                curX_ = resetX;
                curY_ = resetY;
                touchDown_ = driver->touch_down(9, static_cast<int>(curX_), static_cast<int>(curY_));
                return;
            }

            curX_ += dx;
            curY_ += dy;
            if (curX_ < marginX || curX_ > static_cast<float>(abs_ScreenX) - marginX ||
                curY_ < marginY || curY_ > static_cast<float>(abs_ScreenY) - marginY)
            {
                driver->touch_up(9);
                curX_ = resetX;
                curY_ = resetY;
                touchDown_ = driver->touch_down(9, static_cast<int>(curX_), static_cast<int>(curY_));
                return;
            }
            driver->touch_move(9, static_cast<int>(curX_), static_cast<int>(curY_));
        }

        void ReleaseAim()
        {
            if (touchDown_ && driver)
                driver->touch_up(9);
            touchDown_ = false;
        }

        void SetAutoTrigger(bool fire, int customX, int customY)
        {
            if (!fire)
            {
                if (triggerDown_ && driver)
                    driver->touch_up(8);
                triggerDown_ = false;
                return;
            }
            if (!Ensure() || abs_ScreenX <= 0 || abs_ScreenY <= 0)
                return;
            const int fx = Clamp(
                customX > 0 ? customX : static_cast<int>(abs_ScreenX * 0.85f),
                0,
                abs_ScreenX - 1);
            const int fy = Clamp(
                customY > 0 ? customY : static_cast<int>(abs_ScreenY * 0.72f),
                0,
                abs_ScreenY - 1);
            if (!triggerDown_)
                triggerDown_ = driver->touch_down(8, fx, fy);
        }

        bool IsAutoTriggerFiring() const { return triggerDown_; }

        void Restore()
        {
            ReleaseAim();
            SetAutoTrigger(false, 0, 0);
        }

    private:
        bool inited_ = false;
        bool touchDown_ = false;
        bool triggerDown_ = false;
        float curX_ = 0.0f;
        float curY_ = 0.0f;
    };

    std::mutex g_statusMutex;
    DFMAimbot::Status g_aimStatus;


    class SensorGyro
    {
    public:
        ~SensorGyro()
        {
            Restore();
        }

        bool Ensure()
        {
            if (installed_)
                return true;
            if (!driver)
                return false;

            installed_ = driver->gyro_update(
                0.0f,
                0.0f,
                PARADISE_GYRO_MASK_ALL,
                true);
            return installed_;
        }

        bool Write(float x, float y)
        {
            if (!installed_ || !driver)
                return false;
            if (x == lastX_ && y == lastY_)
                return true;

            if (!driver->gyro_update(
                    x,
                    y,
                    PARADISE_GYRO_MASK_ALL,
                    true))
            {
                ++writeFailures_;
                if (writeFailures_ >= 3)
                    Restore();
                return false;
            }

            writeFailures_ = 0;
            lastX_ = x;
            lastY_ = y;
            return true;
        }

        void Restore()
        {
            if (!installed_)
                return;

            if (driver)
            {
                driver->gyro_update(
                    0.0f,
                    0.0f,
                    PARADISE_GYRO_MASK_ALL,
                    false);
            }
            installed_ = false;
            lastX_ = 0.0f;
            lastY_ = 0.0f;
            writeFailures_ = 0;
        }

    private:
        float lastX_ = 0.0f;
        float lastY_ = 0.0f;
        int writeFailures_ = 0;
        bool installed_ = false;
    };

    struct AimState
    {
        uintptr_t actor = 0;
        uint64_t actorChangedAt = 0;
        uint64_t previousStepAt = 0;

        float previousPitchError = 0.0f;
        float previousYawError = 0.0f;
        float previousPitchOutput = 0.0f;
        float previousYawOutput = 0.0f;
        float previousMagnitude = 0.0f;

        float smoothPitch = 0.0f;
        float smoothYaw = 0.0f;
        float orbitAmplitude = 0.0f;
        float orbitTime = 0.0f;
        float transition = 0.0f;
        float microPitch = 0.0f;
        float microYaw = 0.0f;
        float microTargetPitch = 0.0f;
        float microTargetYaw = 0.0f;
        float noisePhase = 0.0f;
        uint64_t microEndsAt = 0;
        uint64_t pauseStartsAt = 0;
        uint64_t pauseEndsAt = 0;
        bool deadZone = false;
        bool hasOutput = false;
        float recoil = 0.0f;
        int controllerMode = -1;

        void Reset(uintptr_t nextActor = 0)
        {
            *this = {};
            actor = nextActor;
            actorChangedAt = NowMilliseconds();
            controllerMode = -1;
        }

        void ChangeTarget(uintptr_t nextActor)
        {
            const bool currentHasOutput = hasOutput;
            Reset(nextActor);
            hasOutput = currentHasOutput;
        }

        void ClearTarget()
        {
            const bool currentHasOutput = hasOutput;
            *this = {};
            hasOutput = currentHasOutput;
            controllerMode = -1;
        }

        void ResetController(int nextMode)
        {
            const uintptr_t currentActor = actor;
            const uint64_t currentActorChangedAt =
                actorChangedAt;
            const bool currentHasOutput = hasOutput;
            *this = {};
            actor = currentActor;
            actorChangedAt = currentActorChangedAt;
            hasOutput = currentHasOutput;
            controllerMode = nextMode;
        }
    };

    float ControlAxis(
        float error,
        float previousError,
        float previousOutput,
        float strength,
        float deltaTime,
        float deadZone)
    {
        const float absoluteError = std::fabs(error);
        const float absoluteOutput = std::fabs(previousOutput);
        if (absoluteError < 0.0001f &&
            absoluteOutput < 0.0001f)
        {
            return 0.0f;
        }

        deltaTime = std::max(deltaTime, 0.001f);
        const float normalized =
            Clamp(
                absoluteError /
                    (deadZone * 2.3f + 0.001f),
                0.0f,
                1.0f);
        const float derivative =
            (error - previousError) /
            deltaTime;
        float desired =
            ((strength * 0.04f + 0.022f) * derivative) +
            error * (strength * 0.85f + 1.05f);

        if (absoluteError < deadZone)
            desired *= 0.18f + normalized * 0.22f;
        else if (absoluteError < deadZone * 2.3f)
            desired *= 0.35f + normalized * 0.65f;

        const bool fastReverse =
            error * derivative < -0.45f &&
            absoluteError < deadZone * 2.6f;
        const bool crossed =
            error * previousError < 0.0f;
        const bool outputOpposes =
            error * previousOutput < -0.0005f;
        if (crossed)
        {
            desired =
                error *
                (0.65f + strength * 0.45f);
        }
        else if (outputOpposes &&
                 absoluteError < deadZone * 2.6f)
        {
            desired =
                error *
                (0.55f + strength * 0.35f);
        }
        else if (fastReverse)
        {
            desired *= 0.28f;
        }

        const float magnitudeFactor =
            Clamp(absoluteError / 5.5f, 0.0f, 1.0f);
        const float speedLimit =
            (strength * 11.2f + 1.2f) *
            (magnitudeFactor * 0.32f + 0.68f);
        desired = Clamp(
            desired,
            -speedLimit,
            speedLimit);

        float tickFactor =
            Clamp(deltaTime / 0.008f, 0.5f, 2.5f);
        float changeLimit =
            tickFactor *
            (strength * 4.8f + 1.1f +
             std::min(absoluteError, 5.0f) * 0.16f);
        if (crossed || outputOpposes)
            changeLimit *= 2.1f;
        else if (fastReverse)
            changeLimit *= 1.45f;

        float output =
            previousOutput +
            Clamp(
                desired - previousOutput,
                -changeLimit,
                changeLimit);
        if ((crossed || outputOpposes) &&
            absoluteError < deadZone * 2.6f)
        {
            output *= 0.25f;
        }
        else if (fastReverse)
        {
            output *= 0.55f;
        }
        if (std::fabs(output) < 0.045f &&
            absoluteError < deadZone * 0.7f)
        {
            return 0.0f;
        }
        return output;
    }

    std::pair<float, float> StepDirect(
        AimState &state,
        float pitchError,
        float yawError,
        float strength,
        float deltaTime,
        bool firing)
    {
        const float magnitude =
            std::sqrt(
                pitchError * pitchError +
                yawError * yawError);
        const float deadZone =
            (1.0f - strength) * 0.085f +
            0.035f;

        if (state.deadZone)
        {
            if (magnitude <=
                deadZone * 1.45f + 0.015f)
            {
                state.deadZone = true;
            }
            else
            {
                state.deadZone = false;
            }
        }
        else if (magnitude >= deadZone)
        {
            state.deadZone = false;
        }
        else
        {
            state.deadZone = true;
        }

        float pitch = ControlAxis(
            pitchError,
            state.previousPitchError,
            state.previousPitchOutput,
            strength,
            deltaTime,
            deadZone);
        float yaw = ControlAxis(
            yawError,
            state.previousYawError,
            state.previousYawOutput,
            strength,
            deltaTime,
            deadZone);
        if (state.deadZone &&
            !firing &&
            std::fabs(pitch) < 0.02f &&
            std::fabs(yaw) < 0.02f)
        {
            pitch = 0.0f;
            yaw = 0.0f;
        }

        state.previousPitchError = pitchError;
        state.previousYawError = yawError;
        state.previousPitchOutput = pitch;
        state.previousYawOutput = yaw;
        state.previousMagnitude = magnitude;
        return {pitch, yaw};
    }

    std::pair<float, float> StepHumanized(
        AimState &state,
        float pitchError,
        float yawError,
        float strength,
        float deltaTime,
        uint64_t now,
        std::mt19937 &random)
    {
        const float magnitude =
            std::sqrt(
                pitchError * pitchError +
                yawError * yawError);

        float cosine = 1.0f;
        if (magnitude > 0.01f &&
            state.previousMagnitude > 0.01f)
        {
            cosine = Clamp(
                (yawError * state.previousYawError +
                 pitchError * state.previousPitchError) /
                    (magnitude *
                     state.previousMagnitude),
                -1.0f,
                1.0f);
        }

        const bool magnitudeJump =
            magnitude - state.previousMagnitude >
                strength * -1.5f + 5.5f &&
            state.previousMagnitude > 0.15f;
        const bool directionJump =
            cosine < 0.65f &&
            state.previousMagnitude > 0.25f;
        if (magnitudeJump || directionJump)
        {
            std::uniform_int_distribution<int> pause(0, 36);
            state.pauseStartsAt = now;
            state.pauseEndsAt =
                now +
                static_cast<uint64_t>(
                    pause(random) +
                    (magnitudeJump ? 44 : 24) +
                    (directionJump ? 10 : 0));
            state.previousPitchOutput *= 0.35f;
            state.previousYawOutput *= 0.35f;
            state.transition = 0.0f;
        }

        float pauseFactor = 1.0f;
        if (now < state.pauseEndsAt)
        {
            const float remaining =
                static_cast<float>(
                    state.pauseEndsAt - now);
            const float span =
                std::max(
                    static_cast<float>(
                        state.pauseEndsAt -
                        state.pauseStartsAt),
                    1.0f);
            const float progress =
                1.0f -
                Clamp(remaining / span, 0.0f, 1.0f);
            pauseFactor =
                progress * 0.88f * progress +
                0.12f;
        }

        float alpha =
            1.0f -
            std::exp(
                -(
                    5.0f +
                    strength * 7.0f +
                    std::min(magnitude, 10.0f) *
                        0.45f) *
                deltaTime);
        if (magnitude < 1.2f)
            alpha *= 0.55f;
        else if (magnitude > 5.0f)
            alpha *= 1.15f;

        const float pitchAlpha =
            Clamp(alpha * 1.02f, 0.0f, 1.0f);
        const float yawAlpha =
            Clamp(alpha * 0.96f, 0.0f, 1.0f);
        state.smoothPitch +=
            (pitchError - state.smoothPitch) *
            pitchAlpha;
        state.smoothYaw +=
            (yawError - state.smoothYaw) *
            yawAlpha;

        const float smoothMagnitude =
            std::sqrt(
                state.smoothPitch *
                    state.smoothPitch +
                state.smoothYaw *
                    state.smoothYaw);
        const float smoothLimit =
            (Clamp(magnitude / 6.0f, 0.0f, 1.0f) *
                 0.25f +
             0.75f) *
            (strength * 13.5f + 2.5f);
        if (smoothMagnitude > smoothLimit)
        {
            const float scale =
                smoothLimit / smoothMagnitude;
            state.smoothPitch *= scale;
            state.smoothYaw *= scale;
        }

        if (magnitude < 3.2f &&
            state.previousMagnitude > 0.18f &&
            (std::min(
                 pitchError *
                     state.previousPitchError,
                 yawError *
                     state.previousYawError) <
                 -0.02f ||
             cosine < 0.15f ||
             (state.previousMagnitude < 2.5f &&
              magnitude >
                  state.previousMagnitude + 0.04f)))
        {
            state.orbitAmplitude =
                Clamp(
                    state.previousMagnitude *
                        ((1.0f - strength) *
                             0.08f +
                         0.1f),
                    0.03f,
                    0.55f);
            state.orbitTime = 0.0f;
        }

        float orbitPitch = 0.0f;
        float orbitYaw = 0.0f;
        if (state.orbitAmplitude > 0.0005f)
        {
            state.orbitTime +=
                deltaTime *
                (strength * 5.0f + 8.0f);
            state.orbitAmplitude *=
                std::exp(
                    (magnitude < 1.5f
                         ? -5.0f
                         : -7.5f) *
                    deltaTime);
            const float reference =
                magnitude > 0.01f
                    ? magnitude
                    : state.previousMagnitude;
            if (reference > 0.01f)
            {
                const float wave =
                    state.orbitAmplitude *
                    std::sin(state.orbitTime);
                orbitPitch =
                    -(yawError / reference) *
                    wave;
                orbitYaw =
                    (pitchError / reference) *
                    wave;
            }
            if (state.orbitAmplitude < 0.01f)
            {
                state.orbitAmplitude = 0.0f;
                state.orbitTime = 0.0f;
            }
        }

        if (state.microEndsAt == 0 ||
            now >= state.microEndsAt)
        {
            std::uniform_real_distribution<float>
                unit(0.0f, 1.0f);
            std::uniform_int_distribution<int>
                duration(0, 85);
            state.noisePhase =
                unit(random) * 6.2832f;
            const int microDuration =
                duration(random);
            float amplitude =
                ((1.0f - strength * 0.6f) *
                     0.03f +
                 0.01f);
            if (magnitude < 1.0f)
                amplitude *= 0.65f;
            if (magnitude > 5.0f)
                amplitude *= 0.85f;
            state.microTargetYaw =
                -amplitude * 0.85f +
                amplitude * 1.7f * unit(random);
            state.microTargetPitch =
                -amplitude +
                amplitude * 2.0f * unit(random);
            state.microEndsAt =
                now +
                static_cast<uint64_t>(
                    microDuration + 95);
        }

        const float microAlpha =
            1.0f -
            std::exp(deltaTime * -10.0f);
        state.microPitch +=
            (state.microTargetPitch -
             state.microPitch) *
            microAlpha;
        state.microYaw +=
            (state.microTargetYaw -
             state.microYaw) *
            microAlpha;

        state.transition =
            std::min(
                state.transition +
                    deltaTime *
                        (strength * 4.0f +
                         4.5f +
                         std::min(magnitude, 8.0f) *
                             0.35f),
                1.0f);
        const float transition =
            state.transition *
            state.transition *
            (3.0f - 2.0f * state.transition);

        state.noisePhase +=
            deltaTime *
            (strength * 0.8f + 1.1f);
        if (state.noisePhase > 6.2832f)
            state.noisePhase -= 6.2832f;
        const float noiseAmplitude =
            (Clamp(magnitude / 0.9f, 0.0f, 1.0f) *
                 0.75f +
             0.25f) *
            (magnitude < 2.5f ? 1.0f : 0.6f) *
            ((1.0f - strength * 0.5f) *
                 0.016f +
             0.008f);
        const float pitchNoise =
            noiseAmplitude *
            std::sin(state.noisePhase * 0.83f);
        const float yawNoise =
            noiseAmplitude *
            std::cos(state.noisePhase * 1.11f);
        const float nearScale =
            Clamp(magnitude / 2.5f, 0.0f, 1.0f) *
                0.18f +
            0.82f;

        float desiredPitch =
            pauseFactor *
            transition *
            (state.smoothPitch * nearScale +
             orbitPitch +
             state.microPitch +
             pitchNoise);
        float desiredYaw =
            pauseFactor *
            transition *
            (state.smoothYaw * nearScale +
             orbitYaw +
             state.microYaw +
             yawNoise * 0.65f);

        const float tickFactor =
            Clamp(deltaTime / 0.008f, 0.5f, 2.5f);
        const float changeLimit =
            tickFactor *
            (strength * 3.2f +
             1.1f +
             std::min(magnitude, 6.0f) *
                 0.12f);
        const float changePitch =
            desiredPitch -
            state.previousPitchOutput;
        const float changeYaw =
            desiredYaw -
            state.previousYawOutput;
        const float changeMagnitude =
            std::sqrt(
                changePitch * changePitch +
                changeYaw * changeYaw);
        if (changeMagnitude > changeLimit)
        {
            const float scale =
                changeLimit / changeMagnitude;
            desiredPitch =
                state.previousPitchOutput +
                changePitch * scale;
            desiredYaw =
                state.previousYawOutput +
                changeYaw * scale;
        }

        state.previousPitchError = pitchError;
        state.previousYawError = yawError;
        state.previousMagnitude = magnitude;
        state.previousPitchOutput = desiredPitch;
        state.previousYawOutput = desiredYaw;
        return {desiredPitch, desiredYaw};
    }

    std::mutex g_snapshotMutex;
    WorkerSnapshot g_snapshot;
    std::atomic<uintptr_t> g_lockedActor{0};
    std::atomic<bool> g_workerRunning{false};
    std::thread g_worker;

    bool ReadTriggers(
        const DFMEspRuntime::FrameContext &frame,
        bool &firing,
        bool &scoping)
    {
        const uintptr_t fireComponent =
            driver->read<uintptr_t>(
                frame.pawn + Offset::Connection::FireComponent);
        firing =
            DFMEspRuntime::IsPointer(fireComponent) &&
            driver->read<uint8_t>(
                fireComponent +
                Offset::Connection::FireState) != 0;

        uintptr_t blackboard =
            driver->read<uintptr_t>(
                frame.pawn +
                Offset::Scope::Blackboard);
        scoping =
            DFMEspRuntime::IsPointer(blackboard) &&
            driver->read<uint8_t>(
                blackboard +
                Offset::Scope::bIsZooming) == 1;
        return true;
    }

    bool CandidateAllowed(
        const DFMAimbot::Candidate &candidate,
        const RuntimeConfig &runtime,
        float centerX,
        float centerY)
    {
        if (candidate.actor == 0 ||
            (runtime.ignoreDown && candidate.down) ||
            (!candidate.headProjected && runtime.bonePriority == 0) ||
            !IsFinite(candidate.world[Head]) ||
            !IsFinite(candidate.distance))
        {
            return false;
        }

        ImVec2 screen = candidate.screen[Head];
        if (runtime.bonePriority == 1)
            screen = candidate.screen[Neck];
        else if (runtime.bonePriority == 2)
            screen = candidate.screen[Pelvis];
        else if (runtime.bonePriority == 3)
        {
            screen.x = (candidate.screen[Head].x + candidate.screen[Pelvis].x) * 0.5f;
            screen.y = (candidate.screen[Head].y + candidate.screen[Pelvis].y) * 0.5f;
        }
        if (!IsFinite(screen.x) ||
            !IsFinite(screen.y))
        {
            return false;
        }
        const float x = screen.x - centerX;
        const float y = screen.y - centerY;
        return x * x + y * y <=
               static_cast<float>(
                   runtime.range * runtime.range);
    }

    const DFMAimbot::Candidate *SelectCandidate(
        const DFMAimbot::Candidate *candidates,
        size_t count,
        const RuntimeConfig &runtime,
        float centerX,
        float centerY)
    {
        uintptr_t locked =
            runtime.continuous
                ? g_lockedActor.load(
                      std::memory_order_acquire)
                : 0;
        if (locked != 0)
        {
            for (size_t index = 0;
                 index < count;
                 ++index)
            {
                if (candidates[index].actor == locked &&
                    CandidateAllowed(
                        candidates[index],
                        runtime,
                        centerX,
                        centerY))
                {
                    return &candidates[index];
                }
            }
            g_lockedActor.store(
                0,
                std::memory_order_release);
        }

        const DFMAimbot::Candidate *best = nullptr;
        float bestScore =
            std::numeric_limits<float>::max();
        for (size_t index = 0;
             index < count;
             ++index)
        {
            const DFMAimbot::Candidate &candidate =
                candidates[index];
            if (!CandidateAllowed(
                    candidate,
                    runtime,
                    centerX,
                    centerY))
            {
                continue;
            }

            ImVec2 aimScreen = candidate.screen[Head];
            if (runtime.bonePriority == 1)
                aimScreen = candidate.screen[Neck];
            else if (runtime.bonePriority == 2)
                aimScreen = candidate.screen[Pelvis];
            else if (runtime.bonePriority == 3)
            {
                aimScreen.x = (candidate.screen[Head].x + candidate.screen[Pelvis].x) * 0.5f;
                aimScreen.y = (candidate.screen[Head].y + candidate.screen[Pelvis].y) * 0.5f;
            }
            const float x = aimScreen.x - centerX;
            const float y = aimScreen.y - centerY;
            const float angleScore =
                std::sqrt(x * x + y * y);
            const float score =
                runtime.targetPriority != 0
                    ? candidate.distance
                    : angleScore;
            if (score < bestScore)
            {
                bestScore = score;
                best = &candidate;
            }
        }
        return best;
    }

    bool SelectAimPoint(
        const DFMAimbot::Candidate &candidate,
        const RuntimeConfig &runtime,
        Vector3 &point)
    {
        if (runtime.bonePriority == 3)
        {
            point = Lerp(
                candidate.world[Head],
                candidate.world[Pelvis],
                0.5f);
            if (!runtime.visibility)
                return IsFinite(point);
            const bool headVisible = !candidate.blocked[Head];
            const bool pelvisVisible = !candidate.blocked[Pelvis];
            if (headVisible || pelvisVisible)
                return IsFinite(point);
        }

        const size_t directIndex =
            runtime.bonePriority == 0 ? Head :
            runtime.bonePriority == 1 ? Neck : Pelvis;
        if (runtime.bonePriority == 0 ||
            runtime.bonePriority == 1 ||
            runtime.bonePriority == 2)
        {
            point = candidate.world[directIndex];
            if (!runtime.visibility || !candidate.blocked[directIndex])
                return IsFinite(point);
        }

        const size_t firstIndex = Head;
        const size_t lastIndex = Pelvis;
        const Vector3 &first = candidate.world[firstIndex];
        const Vector3 &last = candidate.world[lastIndex];

        std::array<Vector3, 16> ordered{};
        std::array<bool, 16> blocked{};
        ordered[0] = first;
        ordered[1] = Lerp(first, last, 0.33333f);
        ordered[2] = Lerp(first, last, 0.66667f);
        ordered[3] = last;
        blocked[0] = candidate.blocked[firstIndex];
        blocked[1] =
            candidate.middleBlocked[
                runtime.bonePriority == 0 ? 0 : 1];
        blocked[2] =
            candidate.middleBlocked[
                runtime.bonePriority == 0 ? 1 : 0];
        blocked[3] = candidate.blocked[lastIndex];
        constexpr std::array<size_t, 12> remainder = {
            LeftShoulder,
            RightShoulder,
            LeftElbow,
            RightElbow,
            LeftHand,
            RightHand,
            LeftHip,
            RightHip,
            LeftKnee,
            RightKnee,
            LeftFoot,
            RightFoot};
        for (size_t index = 0;
             index < remainder.size();
             ++index)
        {
            ordered[index + 4] =
                candidate.world[remainder[index]];
            blocked[index + 4] =
                candidate.blocked[remainder[index]];
        }

        if (!runtime.visibility)
        {
            point = ordered[0];
            return IsFinite(point);
        }

        for (size_t index = 0;
             index < ordered.size();
             ++index)
        {
            if (!blocked[index])
            {
                point = ordered[index];
                return true;
            }
        }
        return false;
    }

    void WorkerMain()
    {
        SensorGyro gyro;
        KernelTouchController ktouch;
        AimState state;
        std::mt19937 random(
            static_cast<uint32_t>(
                std::chrono::steady_clock::now()
                    .time_since_epoch()
                    .count()));

        const auto updateStatus = [&](const WorkerSnapshot &snap,
                                      bool targetLocked,
                                      float errDeg,
                                      const char *chan,
                                      const char *note) {
            std::lock_guard<std::mutex> lock(g_statusMutex);
            g_aimStatus.enabled = snap.config.overlayEnabled;
            g_aimStatus.coordAssist = snap.config.coordAssist;
            g_aimStatus.autoTrigger = snap.config.autoTrigger;
            g_aimStatus.firing = snap.firing;
            g_aimStatus.scoping = snap.scoping;
            g_aimStatus.targetLocked = targetLocked;
            g_aimStatus.autoTriggerFiring = ktouch.IsAutoTriggerFiring();
            g_aimStatus.runMode = snap.config.runMode;
            g_aimStatus.touchMode = snap.config.touchMode;
            g_aimStatus.lockedActor = targetLocked ? snap.target.actor : 0;
            g_aimStatus.errorDeg = errDeg;
            std::snprintf(g_aimStatus.channelName, sizeof(g_aimStatus.channelName),
                          "%s", chan ? chan : "-");
            std::snprintf(g_aimStatus.note, sizeof(g_aimStatus.note),
                          "%s", note ? note : "-");
        };

        while (g_workerRunning.load(
            std::memory_order_acquire))
        {
            WorkerSnapshot snapshot;
            {
                std::lock_guard<std::mutex> lock(
                    g_snapshotMutex);
                snapshot = g_snapshot;
            }

            if (!snapshot.config.enabled)
            {
                g_lockedActor.store(0, std::memory_order_release);
                state.Reset();
                gyro.Restore();
                ktouch.Restore();
                const char *note = snapshot.config.runMode == 0
                    ? (snapshot.config.overlayEnabled ? "单透安全模式：仅绘制引导指示" : "未开启")
                    : "未开启";
                updateStatus(snapshot, false, 0.0f, "暂停输出", note);
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }

            if (snapshot.config.runMode == 2)
            {
                g_lockedActor.store(0, std::memory_order_release);
                state.Reset();
                gyro.Restore();
                ktouch.Restore();
                updateStatus(snapshot, false, 0.0f, "普通触摸[UNSUPPORTED]",
                             "UNSUPPORTED: 需独占/dev/uinput，与只读浮窗冲突，请用1.内核触摸");
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }

            const bool useGyro = (snapshot.config.touchMode == 2);
            const char *channelLabel =
                useGyro ? "内核陀螺仪 (TwT)"
                        : (snapshot.config.touchMode == 1 ? "内核触摸 AimV2" : "内核触摸 v1");

            const bool backendReady = useGyro ? gyro.Ensure() : ktouch.Ensure();
            if (!backendReady)
            {
                g_lockedActor.store(0, std::memory_order_release);
                state.Reset();
                ktouch.Restore();
                updateStatus(snapshot, false, 0.0f, channelLabel,
                             useGyro ? "TwT 陀螺仪未连接或不支持" : "内核触摸未连接 (syscall/无fd)");
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }

            const bool triggered =
                (snapshot.config.scopeTrigger && snapshot.scoping) ||
                (snapshot.config.fireTrigger && snapshot.firing) ||
                (snapshot.config.coordAssist && !snapshot.config.scopeTrigger && !snapshot.config.fireTrigger);
            if (!snapshot.frameValid ||
                !snapshot.target.valid ||
                !triggered)
            {
                if (useGyro)
                    gyro.Write(0.0f, 0.0f);
                else
                    ktouch.ReleaseAim();
                ktouch.SetAutoTrigger(false, snapshot.config.fireBtnX, snapshot.config.fireBtnY);
                if (!triggered)
                {
                    if (state.hasOutput && snapshot.config.continuous)
                        g_lockedActor.store(0, std::memory_order_release);
                    state.Reset();
                }
                else
                {
                    state.ClearTarget();
                }
                updateStatus(snapshot, false, 0.0f, channelLabel,
                             snapshot.target.valid ? "待触发(等待开镜/开火)" : "等待目标");
                std::this_thread::sleep_for(kWorkerPeriod);
                continue;
            }

            const uint64_t now = NowMilliseconds();
            if (state.actor != snapshot.target.actor)
                state.ChangeTarget(snapshot.target.actor);

            if (snapshot.config.continuous && !state.hasOutput)
                g_lockedActor.store(snapshot.target.actor, std::memory_order_release);

            if (now - state.actorChangedAt < static_cast<uint64_t>(kTargetSettleTime.count()))
            {
                if (useGyro)
                    gyro.Write(0.0f, 0.0f);
                updateStatus(snapshot, true, 0.0f, channelLabel, "切换目标稳定中");
            }
            else
            {
                const int controllerMode = snapshot.config.humanized ? 1 : 0;
                if (state.controllerMode != controllerMode)
                    state.ResetController(controllerMode);

                float deltaTime =
                    state.previousStepAt == 0
                        ? 0.008f
                        : Clamp(static_cast<float>(now - state.previousStepAt) / 1000.0f, 0.001f, 0.04f);
                state.previousStepAt = now;

                Vector3 point{};
                if (!CalculateBallisticAimPoint(
                        snapshot.target,
                        snapshot.config,
                        snapshot.view,
                        snapshot.firing,
                        point))
                {
                    if (useGyro)
                        gyro.Write(0.0f, 0.0f);
                    else
                        ktouch.ReleaseAim();
                    ktouch.SetAutoTrigger(false, snapshot.config.fireBtnX, snapshot.config.fireBtnY);
                    state.ClearTarget();
                    updateStatus(snapshot, false, 0.0f, channelLabel, "弹道点无效");
                    std::this_thread::sleep_for(kWorkerPeriod);
                    continue;
                }

                const FMatrix matrix = RotatorToMatrix(snapshot.view.Rotation);
                const Vector3 forward(matrix.M[0][0], matrix.M[0][1], matrix.M[0][2]);
                const Vector3 right(matrix.M[1][0], matrix.M[1][1], matrix.M[1][2]);
                const Vector3 up(matrix.M[2][0], matrix.M[2][1], matrix.M[2][2]);
                const Vector3 delta(
                    point.x - snapshot.view.Location.x,
                    point.y - snapshot.view.Location.y,
                    point.z - snapshot.view.Location.z);
                const float forwardDepth = delta.x * forward.x + delta.y * forward.y + delta.z * forward.z;
                const float rightDepth = delta.x * right.x + delta.y * right.y + delta.z * right.z;
                const float upDepth = delta.x * up.x + delta.y * up.y + delta.z * up.z;

                float pitchError = 0.0f;
                float yawError = 0.0f;
                if (forwardDepth >= 1.0f)
                {
                    pitchError = std::atan2(upDepth, forwardDepth) * kRadiansToDegrees;
                    yawError = std::atan2(rightDepth, forwardDepth) * kRadiansToDegrees;
                }

                const float errDeg = std::sqrt(pitchError * pitchError + yawError * yawError);
                const float strength = Clamp(static_cast<float>(snapshot.config.strength) / 100.0f, 0.01f, 1.0f);
                std::pair<float, float> correction =
                    snapshot.config.humanized
                        ? StepHumanized(state, pitchError, yawError, strength, deltaTime, now, random)
                        : StepDirect(state, pitchError, yawError, strength, deltaTime, snapshot.firing);

                if (useGyro)
                {
                    const float outputScale = static_cast<float>(snapshot.config.strength) / 45.0f * kGyroScale;
                    float gyroX = -correction.second * outputScale;
                    float gyroY = -correction.first * outputScale;
                    if (snapshot.config.invertX) gyroX = -gyroX;
                    if (snapshot.config.invertY) gyroY = -gyroY;
                    gyro.Write(gyroX, gyroY);
                }
                else
                {
                    const float touchGain =
                        (snapshot.config.touchMode == 1 ? 11.5f : 8.5f) *
                        (0.45f + strength * 0.85f);
                    float dx = correction.second * touchGain;
                    float dy = -correction.first * touchGain;
                    if (snapshot.config.invertX) dx = -dx;
                    if (snapshot.config.invertY) dy = -dy;
                    ktouch.MoveDelta(dx, dy);
                }

                const bool fireNow =
                    snapshot.config.autoTrigger &&
                    snapshot.config.runMode == 1 &&
                    forwardDepth >= 1.0f &&
                    errDeg <= 1.8f;
                ktouch.SetAutoTrigger(fireNow, snapshot.config.fireBtnX, snapshot.config.fireBtnY);

                state.hasOutput = true;
                updateStatus(snapshot, true, errDeg, channelLabel,
                             fireNow ? "锁定目标 + 自动扳机开火" : "锁定输出中");
            }

            std::this_thread::sleep_for(kWorkerPeriod);
        }

        gyro.Restore();
        ktouch.Restore();
    }

    void EnsureWorker()
    {
        bool expected = false;
        if (!g_workerRunning.compare_exchange_strong(
                expected,
                true,
                std::memory_order_acq_rel))
        {
            return;
        }
        g_worker =
            std::thread(WorkerMain);
    }

    void Publish(
        const WorkerSnapshot &snapshot)
    {
        std::lock_guard<std::mutex> lock(
            g_snapshotMutex);
        g_snapshot = snapshot;
    }

    void DrawAimOverlay(
        ImDrawList *draw,
        const DFMEspRuntime::FrameContext &frame,
        const WorkerSnapshot &snapshot)
    {
        if (!draw)
            return;

        const ImVec2 center(
            static_cast<float>(abs_ScreenX / 2),
            static_cast<float>(abs_ScreenY / 2));
        draw->AddCircle(
            center,
            static_cast<float>(
                snapshot.config.range),
            kRangeColor,
            18);
        if (!snapshot.target.valid)
            return;

        const DFMEspRuntime::ProjectedPoint target =
            DFMEspRuntime::Project(
                snapshot.target.point,
                frame.projection);
        if (target.depth < 1.0f)
            return;

        const ImVec2 targetScreen(
            static_cast<float>(
                static_cast<int>(
                    target.screen.x)),
            static_cast<float>(
                static_cast<int>(
                    target.screen.y)));
        draw->AddLine(
            center,
            targetScreen,
            kTargetLineColor);
        draw->AddCircle(
            targetScreen,
            8.0f,
            kTargetCircleColor);

        Vector3 predictedPoint{};
        if (!CalculateBallisticAimPoint(
                snapshot.target,
                snapshot.config,
                snapshot.view,
                snapshot.firing,
                predictedPoint))
        {
            return;
        }
        const DFMEspRuntime::ProjectedPoint predicted =
            DFMEspRuntime::Project(
                predictedPoint,
                frame.projection);
        if (predicted.depth < 1.0f)
            return;

        const ImVec2 predictedScreen(
            static_cast<float>(
                static_cast<int>(
                    predicted.screen.x)),
            static_cast<float>(
                static_cast<int>(
                    predicted.screen.y)));
        draw->AddLine(
            targetScreen,
            predictedScreen,
            kPredictionLineColor);
        draw->AddCircleFilled(
            predictedScreen,
            5.0f,
            kPredictionFillColor);
        draw->AddCircle(
            predictedScreen,
            10.0f,
            kPredictionCircleColor);
    }
}

namespace DFMAimbot
{
    size_t SelectCandidateIndex(
        const DFMEspRuntime::FrameContext *frame,
        const Candidate *candidates,
        size_t count)
    {
        const RuntimeConfig runtime = ReadRuntimeConfig();
        if (!frame ||
            !runtime.overlayEnabled ||
            !candidates ||
            count == 0)
        {
            return kNoCandidate;
        }
        const float centerX =
            static_cast<float>(abs_ScreenX) * 0.5f;
        const float centerY =
            static_cast<float>(abs_ScreenY) * 0.5f;
        const Candidate *selected =
            SelectCandidate(
                candidates,
                count,
                runtime,
                centerX,
                centerY);
        return selected
                   ? static_cast<size_t>(selected - candidates)
                   : kNoCandidate;
    }

    void Update(
        const DFMEspRuntime::FrameContext *frame,
        const Candidate *candidates,
        size_t count,
        size_t selectedIndex,
        ImDrawList *draw)
    {
        EnsureWorker();

        WorkerSnapshot snapshot;
        snapshot.config = ReadRuntimeConfig();
        if (!frame ||
            !snapshot.config.overlayEnabled)
        {
            Publish(snapshot);
            return;
        }

        snapshot.frameValid = true;
        snapshot.view = frame->view;
        ReadTriggers(
            *frame,
            snapshot.firing,
            snapshot.scoping);

        if (!candidates || count == 0)
        {
            DrawAimOverlay(
                draw,
                *frame,
                snapshot);
            Publish(snapshot);
            return;
        }

        const Candidate *selected =
            selectedIndex < count
                ? &candidates[selectedIndex]
                : nullptr;
        if (selected)
        {
            Vector3 point;
            if (SelectAimPoint(
                    *selected,
                    snapshot.config,
                    point))
            {
                snapshot.target.actor =
                    selected->actor;
                snapshot.target.valid = true;
                snapshot.target.point = point;
                snapshot.target.velocity =
                    selected->velocity;
                snapshot.target.distance =
                    selected->distance;
            }
        }
        DrawAimOverlay(
            draw,
            *frame,
            snapshot);
        Publish(snapshot);
    }

    Status GetStatus()
    {
        std::lock_guard<std::mutex> lock(g_statusMutex);
        return g_aimStatus;
    }

    void Reset()
    {
        g_lockedActor.store(
            0,
            std::memory_order_release);
        WorkerSnapshot snapshot;
        snapshot.config = ReadRuntimeConfig();
        Publish(snapshot);
    }

    void Shutdown()
    {
        g_lockedActor.store(
            0,
            std::memory_order_release);
        if (g_workerRunning.exchange(
                false,
                std::memory_order_acq_rel) &&
            g_worker.joinable())
        {
            g_worker.join();
        }
        std::lock_guard<std::mutex> lock(
            g_snapshotMutex);
        g_snapshot = {};
    }
}
