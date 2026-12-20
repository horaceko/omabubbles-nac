use std::fmt;
use zeroize::Zeroize;

/// A secret string: no `Clone`, no `Debug`/`Display`, zeroed on drop.
pub struct Secret<T: Zeroize> {
    value: Option<T>,
}

impl<T: Zeroize> Secret<T> {
    pub fn new(value: T) -> Self {
        Self { value: Some(value) }
    }

    pub fn expose(&self) -> &T {
        self.value.as_ref().expect("secret already taken")
    }

    pub fn into_inner(mut self) -> T {
        self.value.take().expect("secret already taken")
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        if let Some(value) = self.value.as_mut() {
            value.zeroize();
        }
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}
