// log linear histogram

const SUB_BITS: u32 = 4;
const SUB: u64 = 1 << SUB_BITS;
const BUCKETS: usize = (64 - SUB_BITS as usize + 1) * SUB as usize;

// histogram
pub struct Histogram {
    buckets: Vec<u64>,
    pub count: u64,
    pub max: u64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self { buckets: vec![0; BUCKETS], count: 0, max: 0 } 
    }
}

fn index(value: u64) -> usize {
    if value < SUB {
        return value as usize;
    }
    let shift: u32 = 63 - value.leading_zeros() - SUB_BITS;
    ((u64::from(shift) + 1) * SUB + (value >> shift) - SUB) as usize
}

fn upperbound(index: usize) -> u64 {
    let index: u64 = index as u64;
    if index < SUB {
        return index;
    }
    let shift: u64 = index / SUB - 1;
    ((SUB + index % SUB) >> shift) + ((1 << shift) - 1)
}

impl Histogram {
    pub fn record(&mut self, value: u64) {
        self.buckets[index(value)] += 1;
        self.count += 1;
        self.max = self.max.max(value);
    }

    pub fn percentile(&self, p: f64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let target: u64 = ((p / 100.0 * self.count as f64).ceil() as u64).max(1);
        let mut seen: u64 = 0;
        for (i: usize, n: &u64) in self.buckets.iter().enumerate() {
            seen += n;
            if seen >= target {
                return upper_bound(index: i).min(self.max);
            }
        }
        self.max
    }
}

//some basic tests
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn percentiles_are_close() {
        let mut h: Histogram = Histogram::default();
        (1..=100_000).for_each(|v: u64| h.record(v));
        for (p: f64, exact: f64) in [(50.0, 50_000.0), (99.0, 99_000.0)] {
            let error: f64 = (h.percentile(p) as f64 - exact).abs() / exact;
            assert!(error < 0.0625, "p{p}: {error}");
        }
        h.record(u64::MAX);
        assert_eq!(h.percentile(100.0), u64::MAX);
    }
}