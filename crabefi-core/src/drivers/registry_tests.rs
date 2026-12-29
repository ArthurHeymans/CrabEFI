use super::{ControllerRegistry, RegisterError};
use crate::efi::allocator::{HOST_TEST_PAGES, with_host_pages};

struct Controller {
    id: usize,
    _state: [u8; 5000],
}

#[test]
fn registry_keeps_every_controller() {
    const CONTROLLERS: usize = 10;
    let mut registry = ControllerRegistry::<Controller>::new("test");
    with_host_pages(|| {
        for id in 0..CONTROLLERS {
            let controller = Controller {
                id,
                _state: [0; 5000],
            };
            assert_eq!(registry.register(controller, |_| unreachable!()), Ok(()));
        }

        assert_eq!(registry.count(), CONTROLLERS);
        for id in 0..CONTROLLERS {
            assert_eq!(registry.with_mut(id, |c| c.id), Some(id));
        }
        assert_eq!(registry.with_mut(CONTROLLERS, |c| c.id), None);
        let mut seen = 0;
        registry.for_each_mut(|c| {
            assert_eq!(c.id, seen);
            seen += 1;
        });
        assert_eq!(seen, CONTROLLERS);

        // SAFETY: stand-in controllers have no hardware or outstanding users.
        unsafe { registry.drain_and_free() };
    });
}

#[test]
fn registry_reports_a_full_heap() {
    let registry = ControllerRegistry::<Controller>::new("test");
    let mut discarded = None;
    let (result, _) = crate::test_allocator::with_budget(0, || {
        registry.register(
            Controller {
                id: 42,
                _state: [0; 5000],
            },
            |controller| {
                assert_eq!(registry.count(), 0);
                discarded = Some(controller.id);
            },
        )
    });
    assert_eq!(result, Err(RegisterError::OutOfHeap));
    assert_eq!(discarded, Some(42));
}

#[test]
fn registry_returns_the_controller_when_pages_are_exhausted() {
    with_host_pages(|| {
        let all_pages = crate::efi::allocate_pages(HOST_TEST_PAGES).unwrap();
        let registry = ControllerRegistry::<Controller>::new("test");
        let mut discarded = None;
        let result = registry.register(
            Controller {
                id: 42,
                _state: [0; 5000],
            },
            |controller| {
                assert_eq!(registry.count(), 0);
                discarded = Some(controller.id);
            },
        );
        crate::efi::free_pages(all_pages, HOST_TEST_PAGES);
        assert_eq!(result, Err(RegisterError::OutOfPages));
        assert_eq!(discarded, Some(42));
        assert_eq!(registry.count(), 0);
    });
}
