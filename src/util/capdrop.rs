use caps::CapSet;
use tracing::debug;

pub fn drop_effective() {
    if let Err(err) = clear_effective() {
        debug!("capability drop skipped: {err:?}");
    }
    if let Err(err) = clear_permitted() {
        debug!("permitted set not cleared: {err:?}");
    }
}

fn clear_effective() -> Result<(), caps::errors::CapsError> {
    caps::clear(None, CapSet::Effective)
}

fn clear_permitted() -> Result<(), caps::errors::CapsError> {
    caps::clear(None, CapSet::Permitted)
}
