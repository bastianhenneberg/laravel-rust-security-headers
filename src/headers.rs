//! The values of the headers besides the Content Security Policy.

/// `Referrer-Policy`: how much of the page's URL other requests carry in their `Referer` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ReferrerPolicy {
    /// `no-referrer`: never.
    NoReferrer,
    /// `same-origin`: the full URL to the own origin, nothing to others.
    SameOrigin,
    /// `strict-origin`: only the origin, and nothing from HTTPS to HTTP.
    StrictOrigin,
    /// `strict-origin-when-cross-origin`: the full URL to the own origin, only the origin to others, and nothing
    /// from HTTPS to HTTP. A path holding a secret, such as a password reset link's token, never leaves the
    /// application. The browsers' default, sent so that no older default applies.
    #[default]
    StrictOriginWhenCrossOrigin,
}

impl ReferrerPolicy {
    pub(crate) const fn value(self) -> &'static str {
        match self {
            Self::NoReferrer => "no-referrer",
            Self::SameOrigin => "same-origin",
            Self::StrictOrigin => "strict-origin",
            Self::StrictOriginWhenCrossOrigin => "strict-origin-when-cross-origin",
        }
    }
}

/// `Cross-Origin-Opener-Policy`: whether a window another site opened, or that opened another site, shares a
/// browsing context group with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CrossOriginOpenerPolicy {
    /// `same-origin`: only with pages of the own origin. A site that opens the application loses its handle on
    /// the window.
    #[default]
    SameOrigin,
    /// `same-origin-allow-popups`: like `same-origin`, but popups the application opens keep their opener, as
    /// some OAuth and payment flows need.
    SameOriginAllowPopups,
}

impl CrossOriginOpenerPolicy {
    pub(crate) const fn value(self) -> &'static str {
        match self {
            Self::SameOrigin => "same-origin",
            Self::SameOriginAllowPopups => "same-origin-allow-popups",
        }
    }
}

/// `Cross-Origin-Resource-Policy`: which sites may load the application's responses, such as its images, into
/// their pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CrossOriginResourcePolicy {
    /// `same-origin`: only the own origin.
    #[default]
    SameOrigin,
    /// `same-site`: the own site, subdomains included.
    SameSite,
    /// `cross-origin`: every site, as a public CDN of images needs.
    CrossOrigin,
}

impl CrossOriginResourcePolicy {
    pub(crate) const fn value(self) -> &'static str {
        match self {
            Self::SameOrigin => "same-origin",
            Self::SameSite => "same-site",
            Self::CrossOrigin => "cross-origin",
        }
    }
}

/// A browser feature `Permissions-Policy` decides about.
///
/// Only features Chromium knows are listed: it reports an unknown name as an error in every page's console.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Feature {
    /// `accelerometer`
    Accelerometer,
    /// `autoplay`
    Autoplay,
    /// `bluetooth`
    Bluetooth,
    /// `camera`
    Camera,
    /// `clipboard-read`
    ClipboardRead,
    /// `clipboard-write`
    ClipboardWrite,
    /// `display-capture`
    DisplayCapture,
    /// `encrypted-media`
    EncryptedMedia,
    /// `fullscreen`
    Fullscreen,
    /// `geolocation`
    Geolocation,
    /// `gyroscope`
    Gyroscope,
    /// `hid`
    Hid,
    /// `idle-detection`
    IdleDetection,
    /// `local-fonts`
    LocalFonts,
    /// `magnetometer`
    Magnetometer,
    /// `microphone`
    Microphone,
    /// `midi`
    Midi,
    /// `payment`
    Payment,
    /// `picture-in-picture`
    PictureInPicture,
    /// `publickey-credentials-create`
    PublickeyCredentialsCreate,
    /// `publickey-credentials-get`
    PublickeyCredentialsGet,
    /// `screen-wake-lock`
    ScreenWakeLock,
    /// `serial`
    Serial,
    /// `usb`
    Usb,
    /// `web-share`
    WebShare,
    /// `xr-spatial-tracking`
    XrSpatialTracking,
}

impl Feature {
    const fn name(self) -> &'static str {
        match self {
            Self::Accelerometer => "accelerometer",
            Self::Autoplay => "autoplay",
            Self::Bluetooth => "bluetooth",
            Self::Camera => "camera",
            Self::ClipboardRead => "clipboard-read",
            Self::ClipboardWrite => "clipboard-write",
            Self::DisplayCapture => "display-capture",
            Self::EncryptedMedia => "encrypted-media",
            Self::Fullscreen => "fullscreen",
            Self::Geolocation => "geolocation",
            Self::Gyroscope => "gyroscope",
            Self::Hid => "hid",
            Self::IdleDetection => "idle-detection",
            Self::LocalFonts => "local-fonts",
            Self::Magnetometer => "magnetometer",
            Self::Microphone => "microphone",
            Self::Midi => "midi",
            Self::Payment => "payment",
            Self::PictureInPicture => "picture-in-picture",
            Self::PublickeyCredentialsCreate => "publickey-credentials-create",
            Self::PublickeyCredentialsGet => "publickey-credentials-get",
            Self::ScreenWakeLock => "screen-wake-lock",
            Self::Serial => "serial",
            Self::Usb => "usb",
            Self::WebShare => "web-share",
            Self::XrSpatialTracking => "xr-spatial-tracking",
        }
    }
}

/// Who may use a [`Feature`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Allow {
    /// `()`: nobody, not even the application.
    Nobody,
    /// `(self)`: the application's own pages, but no frame of another origin.
    SelfOrigin,
}

/// `Permissions-Policy`: which browser features the application's pages, and frames in them, may use.
///
/// ```
/// use laravel_rust_security_headers::{Allow, Feature, PermissionsPolicy};
///
/// let policy = PermissionsPolicy::strict().allow(Feature::Camera, Allow::SelfOrigin);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionsPolicy {
    features: Vec<(Feature, Allow)>,
}

impl PermissionsPolicy {
    /// Every listed feature switched off, except the ones an application of forms and lists uses on its own pages:
    /// writing to the clipboard (a "copy" button), fullscreen, and passkeys (`publickey-credentials-*`).
    #[must_use]
    pub fn strict() -> Self {
        let own = [
            Feature::ClipboardWrite,
            Feature::Fullscreen,
            Feature::PublickeyCredentialsCreate,
            Feature::PublickeyCredentialsGet,
        ];
        let features = [
            Feature::Accelerometer,
            Feature::Autoplay,
            Feature::Bluetooth,
            Feature::Camera,
            Feature::ClipboardRead,
            Feature::ClipboardWrite,
            Feature::DisplayCapture,
            Feature::EncryptedMedia,
            Feature::Fullscreen,
            Feature::Geolocation,
            Feature::Gyroscope,
            Feature::Hid,
            Feature::IdleDetection,
            Feature::LocalFonts,
            Feature::Magnetometer,
            Feature::Microphone,
            Feature::Midi,
            Feature::Payment,
            Feature::PictureInPicture,
            Feature::PublickeyCredentialsCreate,
            Feature::PublickeyCredentialsGet,
            Feature::ScreenWakeLock,
            Feature::Serial,
            Feature::Usb,
            Feature::WebShare,
            Feature::XrSpatialTracking,
        ];

        Self {
            features: features
                .into_iter()
                .map(|feature| {
                    (
                        feature,
                        if own.contains(&feature) {
                            Allow::SelfOrigin
                        } else {
                            Allow::Nobody
                        },
                    )
                })
                .collect(),
        }
    }

    /// Decide who may use `feature`, in place of what the policy said about it.
    #[must_use]
    pub fn allow(mut self, feature: Feature, allow: Allow) -> Self {
        match self.features.iter_mut().find(|(listed, _)| *listed == feature) {
            Some(entry) => entry.1 = allow,
            None => self.features.push((feature, allow)),
        }
        self
    }

    pub(crate) fn value(&self) -> String {
        self.features
            .iter()
            .map(|(feature, allow)| match allow {
                Allow::Nobody => format!("{}=()", feature.name()),
                Allow::SelfOrigin => format!("{}=(self)", feature.name()),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_strict_permissions_policy_keeps_what_the_own_pages_use() {
        let value = PermissionsPolicy::strict().value();

        assert!(value.starts_with("accelerometer=(), autoplay=(), bluetooth=(), camera=()"));
        assert!(value.contains("clipboard-read=(), clipboard-write=(self)"));
        assert!(value.contains("publickey-credentials-get=(self)"));
        assert!(value.ends_with("xr-spatial-tracking=()"));
    }

    #[test]
    fn allowing_a_feature_replaces_its_entry() {
        let value = PermissionsPolicy::strict()
            .allow(Feature::Camera, Allow::SelfOrigin)
            .value();

        assert!(value.contains("camera=(self)"));
        assert_eq!(value.matches("camera=").count(), 1);
    }
}
