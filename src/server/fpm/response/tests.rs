use super::*;
use tokio::sync::Semaphore;

#[test]
fn memory_response_permits_follow_all_transport_clones() -> Result<(), Box<dyn std::error::Error>> {
    let memory = Arc::new(Semaphore::new(1024));
    let slots = Arc::new(Semaphore::new(1));
    let bytes = Bytes::from_owner(HeldMemory {
        bytes: b"buffered response".to_vec(),
        _memory: memory.clone().try_acquire_many_owned(1024)?,
        _slot: slots.clone().try_acquire_owned()?,
        _peer: None,
    });
    let transport = bytes.slice(..8);
    drop(bytes);
    assert_eq!(memory.available_permits(), 0);
    assert_eq!(slots.available_permits(), 0);
    assert_eq!(transport, b"buffered".as_slice());
    drop(transport);
    assert_eq!(memory.available_permits(), 1024);
    assert_eq!(slots.available_permits(), 1);
    Ok(())
}
