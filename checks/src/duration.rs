//! Go's duration strings, as Kubernetes writes them in its configuration: `5m`, `4h0m0s`, `300s`, `1.5h`, `250ms`.

/// The duration `text` names, in nanoseconds; `None` if it is not one, or overflows.
pub fn parse(text: &str) -> Option<u128> {
    let mut rest = text.trim();
    if rest == "0" {
        return Some(0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: u128 = 0;
    while !rest.is_empty() {
        let number_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let (number, after) = rest.split_at(number_end);
        if number.is_empty() {
            return None;
        }
        let unit_end = after
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(after.len());
        let (unit, next) = after.split_at(unit_end);
        let scale: u128 = match unit {
            "h" => 3_600_000_000_000,
            "m" => 60_000_000_000,
            "s" => 1_000_000_000,
            "ms" => 1_000_000,
            "us" | "µs" => 1_000,
            "ns" => 1,
            _ => return None,
        };
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if whole.is_empty() && fraction.is_empty() {
            return None;
        }
        let whole: u128 = if whole.is_empty() {
            0
        } else {
            whole.parse().ok()?
        };
        let mut part = whole.checked_mul(scale)?;
        if !fraction.is_empty() {
            let digits: u128 = fraction.parse().ok()?;
            let denominator = 10u128.checked_pow(fraction.len() as u32)?;
            part = part.checked_add(digits.checked_mul(scale)? / denominator)?;
        }
        total = total.checked_add(part)?;
        rest = next;
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn kubernetes_forms_are_read() {
        assert_eq!(parse("5m"), Some(300_000_000_000));
        assert_eq!(parse("4h0m0s"), Some(14_400_000_000_000));
        assert_eq!(parse("300s"), parse("5m"));
        assert_eq!(parse("1.5h"), Some(5_400_000_000_000));
        assert_eq!(parse("250ms"), Some(250_000_000));
        assert_eq!(parse("0"), Some(0));
    }

    #[test]
    fn what_is_not_a_duration_is_refused() {
        for bad in ["", "5", "m", "5x", "h5", "1..5h", "."] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }
}
