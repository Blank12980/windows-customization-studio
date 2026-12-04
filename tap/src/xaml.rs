//! Интерфейсы XAML-диагностики, описанные по `xamlOM.h` (Windows SDK 10.0.26100).
//!
//! В крейте `windows` этих интерфейсов нет, поэтому порядок методов и раскладка
//! структур переписаны вручную и сверены с заголовком. Ошибка в порядке методов
//! привела бы к падению Explorer, поэтому ничего здесь не «улучшается» на глаз.

use std::ffi::c_void;
use windows::Win32::Foundation::RECT;
use windows::core::{HRESULT, IUnknown, IUnknown_Vtbl, interface};

pub type InstanceHandle = u64;

/// Строка BSTR, принадлежащая вызывающему: освобождать её здесь не нужно.
pub type RawBstr = *const u16;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SourceInfo {
    pub file_name: RawBstr,
    pub line: u32,
    pub column: u32,
    pub position: u32,
    pub hash: RawBstr,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ParentChildRelation {
    pub parent: InstanceHandle,
    pub child: InstanceHandle,
    pub index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VisualElement {
    pub handle: InstanceHandle,
    pub source: SourceInfo,
    pub type_name: RawBstr,
    pub name: RawBstr,
    pub children: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PropertyChainSource {
    pub handle: InstanceHandle,
    pub target_type: RawBstr,
    pub name: RawBstr,
    pub source: i32,
    pub info: SourceInfo,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PropertyChainValue {
    pub index: u32,
    pub type_name: RawBstr,
    pub declaring_type: RawBstr,
    pub value_type: RawBstr,
    pub item_type: RawBstr,
    pub value: RawBstr,
    pub overridden: i32,
    pub metadata_bits: i64,
    pub property_name: RawBstr,
    pub chain_index: u32,
}

/// Значение свойства — дескриптор экземпляра (а не строка).
#[allow(dead_code)] // понадобится при замене заливки, когда дерево панели станет доступно
pub const IS_VALUE_HANDLE: i64 = 0x1;

pub const MUTATION_ADD: i32 = 0;

#[interface("AA7A8931-80E4-4FEC-8F3B-553F87B4966E")]
pub unsafe trait IVisualTreeServiceCallback: IUnknown {
    pub unsafe fn OnVisualTreeChange(
        &self,
        relation: ParentChildRelation,
        element: VisualElement,
        mutation: i32,
    ) -> HRESULT;
}

#[interface("A593B11A-D17F-48BB-8F66-83910731C8A5")]
pub unsafe trait IVisualTreeService: IUnknown {
    pub unsafe fn AdviseVisualTreeChange(&self, callback: *mut c_void) -> HRESULT;
    pub unsafe fn UnadviseVisualTreeChange(&self, callback: *mut c_void) -> HRESULT;
    pub unsafe fn GetEnums(&self, count: *mut u32, enums: *mut *mut c_void) -> HRESULT;
    pub unsafe fn CreateInstance(
        &self,
        type_name: *const u16,
        value: *const u16,
        handle: *mut InstanceHandle,
    ) -> HRESULT;
    pub unsafe fn GetPropertyValuesChain(
        &self,
        handle: InstanceHandle,
        source_count: *mut u32,
        sources: *mut *mut PropertyChainSource,
        property_count: *mut u32,
        values: *mut *mut PropertyChainValue,
    ) -> HRESULT;
    pub unsafe fn SetProperty(
        &self,
        handle: InstanceHandle,
        value: InstanceHandle,
        index: u32,
    ) -> HRESULT;
    pub unsafe fn ClearProperty(&self, handle: InstanceHandle, index: u32) -> HRESULT;
    pub unsafe fn GetCollectionCount(&self, handle: InstanceHandle, count: *mut u32) -> HRESULT;
    pub unsafe fn GetCollectionElements(
        &self,
        handle: InstanceHandle,
        start: u32,
        count: *mut u32,
        values: *mut *mut c_void,
    ) -> HRESULT;
    pub unsafe fn AddChild(
        &self,
        parent: InstanceHandle,
        child: InstanceHandle,
        index: u32,
    ) -> HRESULT;
    pub unsafe fn RemoveChild(&self, parent: InstanceHandle, index: u32) -> HRESULT;
    pub unsafe fn ClearChildren(&self, parent: InstanceHandle) -> HRESULT;
}

#[interface("18C9E2B6-3F43-4116-9F2B-FF935D7770D2")]
pub unsafe trait IXamlDiagnostics: IUnknown {
    pub unsafe fn GetDispatcher(&self, dispatcher: *mut *mut c_void) -> HRESULT;
    pub unsafe fn GetUiLayer(&self, layer: *mut *mut c_void) -> HRESULT;
    pub unsafe fn GetApplication(&self, application: *mut *mut c_void) -> HRESULT;
    pub unsafe fn GetIInspectableFromHandle(
        &self,
        handle: InstanceHandle,
        instance: *mut *mut c_void,
    ) -> HRESULT;
    pub unsafe fn GetHandleFromIInspectable(
        &self,
        instance: *mut c_void,
        handle: *mut InstanceHandle,
    ) -> HRESULT;
    pub unsafe fn HitTest(
        &self,
        rect: RECT,
        count: *mut u32,
        handles: *mut *mut InstanceHandle,
    ) -> HRESULT;
    pub unsafe fn RegisterInstance(
        &self,
        instance: *mut c_void,
        handle: *mut InstanceHandle,
    ) -> HRESULT;
    pub unsafe fn GetInitializationData(&self, data: *mut *mut u16) -> HRESULT;
}

/// Читает BSTR (длина в байтах лежит в четырёх байтах перед текстом).
pub fn bstr(text: RawBstr) -> String {
    if text.is_null() {
        return String::new();
    }
    unsafe {
        let bytes = *(text as *const u32).sub(1) as usize;
        String::from_utf16_lossy(std::slice::from_raw_parts(text, bytes / 2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    /// Размеры и смещения должны совпадать с MIDL-структурами из xamlOM.h на x64.
    #[test]
    fn struct_layouts_match_the_midl_definitions() {
        assert_eq!(size_of::<SourceInfo>(), 32);
        assert_eq!(size_of::<ParentChildRelation>(), 24);
        assert_eq!(offset_of!(ParentChildRelation, index), 16);
        assert_eq!(size_of::<VisualElement>(), 64);
        assert_eq!(offset_of!(VisualElement, source), 8);
        assert_eq!(offset_of!(VisualElement, type_name), 40);
        assert_eq!(offset_of!(VisualElement, name), 48);
        assert_eq!(offset_of!(VisualElement, children), 56);
        assert_eq!(size_of::<PropertyChainSource>(), 64);
        assert_eq!(size_of::<PropertyChainValue>(), 80);
        assert_eq!(offset_of!(PropertyChainValue, overridden), 48);
        assert_eq!(offset_of!(PropertyChainValue, metadata_bits), 56);
        assert_eq!(offset_of!(PropertyChainValue, property_name), 64);
        assert_eq!(offset_of!(PropertyChainValue, chain_index), 72);
        assert_eq!(align_of::<VisualElement>(), 8);
    }

    #[test]
    fn bstr_reads_the_length_prefix() {
        let text = windows::core::BSTR::from("Rectangle Тест");
        assert_eq!(bstr(text.as_ptr()), "Rectangle Тест");
        assert_eq!(bstr(std::ptr::null()), "");
    }
}
