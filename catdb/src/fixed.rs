//! A vector whose capacity is fixed when it is made: from a bound that holds
//! by construction (the caller states why). Exceeding it is a bug, so it
//! panics instead of quietly reallocating (and holding old and new at once).

pub struct Fixed<T> {
    v: Vec<T>,
    what: &'static str,
}

impl<T> Fixed<T> {
    pub fn new(cap: usize, what: &'static str) -> Self {
        Fixed {
            v: Vec::with_capacity(cap),
            what,
        }
    }
    pub fn push(&mut self, x: T) {
        assert!(
            self.v.len() < self.v.capacity(),
            "ptcatdb: {} exceeded its bound ({})",
            self.what,
            self.v.capacity()
        );
        self.v.push(x);
    }
    pub fn extend_from_slice(&mut self, xs: &[T])
    where
        T: Clone,
    {
        assert!(
            self.v.len() + xs.len() <= self.v.capacity(),
            "ptcatdb: {} exceeded its bound ({})",
            self.what,
            self.v.capacity()
        );
        self.v.extend_from_slice(xs);
    }
    pub fn truncate(&mut self, n: usize) {
        self.v.truncate(n);
    }
    pub fn len(&self) -> usize {
        self.v.len()
    }
    pub fn is_empty(&self) -> bool {
        self.v.is_empty()
    }
    pub fn as_slice(&self) -> &[T] {
        &self.v
    }
    pub fn as_mut_slice(&mut self) -> &mut [T] {
        &mut self.v
    }
}

impl<T> std::ops::Index<usize> for Fixed<T> {
    type Output = T;
    fn index(&self, i: usize) -> &T {
        &self.v[i]
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[should_panic(expected = "exceeded its bound")]
    fn refuses_to_grow() {
        let mut f = super::Fixed::new(1, "test");
        f.push(1);
        f.push(2);
    }
}
