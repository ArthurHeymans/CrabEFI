use crate::MAX_VARIABLE_NAME_LEN;

/// A variable name with its terminating NUL, on the stack.
pub struct TerminatedName {
    units: [u16; MAX_VARIABLE_NAME_LEN + 1],
    len: usize,
}

impl TerminatedName {
    /// Copy `name` up to its first NUL. `None` if that is empty or longer than
    /// the runtime image accepts.
    pub fn new(name: &[u16]) -> Option<Self> {
        let name = name.split(|&unit| unit == 0).next()?;
        if name.is_empty() || name.len() > MAX_VARIABLE_NAME_LEN {
            return None;
        }
        let mut units = [0; MAX_VARIABLE_NAME_LEN + 1];
        for (unit, &source) in units.iter_mut().zip(name) {
            *unit = source;
        }
        Some(Self {
            units,
            len: name.len(),
        })
    }

    pub fn with_nul(&self) -> &[u16] {
        self.units.get(..=self.len).unwrap_or_default()
    }

    pub fn as_units(&self) -> &[u16] {
        self.units.get(..self.len).unwrap_or_default()
    }
}
