import { expect } from 'chai';
import { shallowMount, flushPromises } from '@vue/test-utils';
import ArgsPicker from '@/components/ArgsPicker.vue';

describe('ArgsPicker.vue', () => {
  it('saveVar adds the arg and closes the edit dialog', async () => {
    const wrapper = shallowMount(ArgsPicker, {
      props: { vars: [] },
      global: {
        // the stubs render their default slot, as the stubs of @vue/test-utils 1 did
        renderStubDefaultSlot: true,
        mocks: { $t: (k) => k },
        stubs: {
          'v-dialog': {
            template: '<div><slot /></div>',
          },
          // Vuetify 3: validate() resolves to { valid }.
          'v-form': {
            template: '<form><slot /></form>',
            methods: {
              validate: async () => ({ valid: true }),
              resetValidation: () => {},
            },
          },
        },
      },
    });

    wrapper.vm.editVar(null);
    await wrapper.vm.$nextTick();

    wrapper.vm.editedVar.name = '--check';

    // `@keydown.enter` on a component is a component event, not a DOM event,
    // so emit it through the stubbed v-text-field instead of `trigger()`.
    wrapper.findComponent({ name: 'VTextField' }).vm.$emit('keydown', {
      type: 'keydown',
      key: 'Enter',
      keyCode: 13,
      preventDefault: () => {},
    });
    // saveVar awaits the form validation
    await flushPromises();

    expect(wrapper.emitted().change[0][0]).to.deep.equal(['--check']);
    expect(wrapper.vm.editDialog).to.equal(false);
  });

  it('renders combobox autocomplete when suggestions are provided and normalizes values', async () => {
    const wrapper = shallowMount(ArgsPicker, {
      props: {
        vars: ['sshd'],
        suggestions: ['cert_broker', 'pve_firewall', 'sshd'],
        loading: false,
        title: 'Tags',
        testId: 'taskParams-tags',
      },
      global: {
        renderStubDefaultSlot: true,
        mocks: { $t: (k) => k },
      },
    });

    const combo = wrapper.findComponent({ name: 'VCombobox' });
    expect(combo.exists()).to.equal(true);
    expect(combo.props('items')).to.deep.equal(['cert_broker', 'pve_firewall', 'sshd']);

    combo.vm.$emit('update:modelValue', ['sshd', ' cert_broker , pve_firewall ', 'sshd', '   ']);
    await wrapper.vm.$nextTick();

    expect(wrapper.emitted().change[0][0]).to.deep.equal(['sshd', 'cert_broker', 'pve_firewall']);

    // Typing a custom value and blurring without pressing Enter still commits it.
    wrapper.vm.comboSearch = 'raspi_apt';
    combo.vm.$emit('blur');
    await wrapper.vm.$nextTick();

    expect(wrapper.emitted().change[1][0]).to.deep.equal(['sshd', 'raspi_apt']);
    expect(wrapper.vm.comboSearch).to.equal('');
  });
});
